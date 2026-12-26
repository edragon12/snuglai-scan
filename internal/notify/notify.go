// Package notify sends opt-in scan summaries. A default scan never calls this
// package, so regular scans stay offline. Payloads contain host, score, counts,
// baseline deltas, and finding titles only — never evidence, secrets, or file contents.
package notify

import (
	"fmt"
	"os"
	"strings"

	"snuglai-scan/internal/model"
	"snuglai-scan/internal/redact"
	"snuglai-scan/internal/report"
)

const topN = 5

// Options are the CLI notification flags after URL/env resolution.
type Options struct {
	SlackURL     string
	WebhookURL   string
	EmailTo      string
	OnChange     bool
	Slack        bool
	Webhook      bool
	Email        bool
	UpdateNotice string // optional; included in payloads when a scheduled --check-update found a newer release
}

func (o Options) Enabled() bool {
	return o.Slack || o.Webhook || o.Email
}

// Summary is the safe, secret-free view of a report used by every channel.
type Summary struct {
	Tool         string           `json:"tool"`
	Version      string           `json:"version"`
	Host         string           `json:"host"`
	Score        int              `json:"score"`
	Grade        string           `json:"grade"`
	Counts       map[string]int   `json:"counts"`
	Baseline     *BaselineSummary `json:"baseline_diff,omitempty"`
	TopFindings  []FindingTitle   `json:"top_findings"`
	UpdateNotice string           `json:"update_notice,omitempty"`
	Text         string           `json:"text"`
	Content      string           `json:"content"` // Discord-compatible alias of Text
}

type BaselineSummary struct {
	NewCount      int `json:"new_count"`
	FixedCount    int `json:"fixed_count"`
	Unchanged     int `json:"unchanged_count"`
	PreviousScore int `json:"previous_score"`
	CurrentScore  int `json:"current_score"`
	ScoreDelta    int `json:"score_delta"`
}

type FindingTitle struct {
	Severity string `json:"severity"`
	Title    string `json:"title"`
}

// BuildSummary constructs a notification payload from a finished report.
// Finding evidence, paths, remediation, inventory, and network details are omitted.
func BuildSummary(r *model.Report) Summary {
	return BuildSummaryNotice(r, "")
}

// BuildSummaryNotice is BuildSummary plus an optional update-available line.
func BuildSummaryNotice(r *model.Report, updateNotice string) Summary {
	s := Summary{
		Tool:         "snuglai-scan",
		Version:      r.Version,
		Host:         r.Host.Hostname,
		Score:        r.Score,
		Grade:        r.Grade,
		Counts:       r.Counts,
		UpdateNotice: strings.TrimSpace(updateNotice),
	}
	if s.Counts == nil {
		s.Counts = map[string]int{}
	}
	if d := r.BaselineDiff; d != nil {
		s.Baseline = &BaselineSummary{
			NewCount: d.NewCount, FixedCount: d.FixedCount, Unchanged: d.UnchangedCount,
			PreviousScore: d.PreviousScore, CurrentScore: d.CurrentScore, ScoreDelta: d.ScoreDelta,
		}
	}
	for _, f := range r.Findings {
		if f.Severity < model.Low {
			continue
		}
		s.TopFindings = append(s.TopFindings, FindingTitle{
			Severity: strings.ToLower(f.Severity.String()),
			Title:    redact.Scrub(f.Title),
		})
		if len(s.TopFindings) >= topN {
			break
		}
	}
	if s.TopFindings == nil {
		s.TopFindings = []FindingTitle{}
	}
	s.Text = redact.Scrub(formatText(s))
	s.Content = s.Text
	return s
}

func formatText(s Summary) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Snuglai AI Risk Audit — %s\n", s.Host)
	fmt.Fprintf(&b, "Score: %d/100 (grade %s)\n", s.Score, s.Grade)
	fmt.Fprintf(&b, "Critical %d  High %d  Medium %d  Low %d  Info %d\n",
		s.Counts["critical"], s.Counts["high"], s.Counts["medium"], s.Counts["low"], s.Counts["info"])
	if s.Baseline != nil {
		fmt.Fprintf(&b, "Baseline: %d new, %d fixed, %d unchanged; score %d -> %d (%+d)\n",
			s.Baseline.NewCount, s.Baseline.FixedCount, s.Baseline.Unchanged,
			s.Baseline.PreviousScore, s.Baseline.CurrentScore, s.Baseline.ScoreDelta)
	}
	if len(s.TopFindings) > 0 {
		b.WriteString("Top findings:\n")
		for _, f := range s.TopFindings {
			fmt.Fprintf(&b, "- [%s] %s\n", strings.ToUpper(f.Severity), f.Title)
		}
	}
	if s.UpdateNotice != "" {
		b.WriteString(s.UpdateNotice)
		b.WriteByte('\n')
	}
	return strings.TrimRight(b.String(), "\n")
}

// ShouldSend reports whether --notify-on-change allows a notification.
// Without a baseline the gate cannot tell, so the notification is sent.
func ShouldSend(r *model.Report, onChange bool) bool {
	if !onChange {
		return true
	}
	d := r.BaselineDiff
	if d == nil {
		return true
	}
	if d.NewCount > 0 {
		return true
	}
	if d.CurrentScore < d.PreviousScore {
		return true
	}
	return false
}

// Resolve fills URLs from flags or environment variables.
func Resolve(slackSet, webhookSet, email bool, slackURL, webhookURL, emailTo string, getenv func(string) string) (Options, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	o := Options{Email: email, EmailTo: emailTo, Slack: slackSet, Webhook: webhookSet}
	if slackSet {
		o.SlackURL = strings.TrimSpace(slackURL)
		if o.SlackURL == "" {
			o.SlackURL = strings.TrimSpace(getenv("SNUGLAI_SLACK_WEBHOOK"))
		}
		if o.SlackURL == "" {
			return o, fmt.Errorf("--notify-slack requires a URL or SNUGLAI_SLACK_WEBHOOK")
		}
	}
	if webhookSet {
		o.WebhookURL = strings.TrimSpace(webhookURL)
		if o.WebhookURL == "" {
			o.WebhookURL = strings.TrimSpace(getenv("SNUGLAI_WEBHOOK_URL"))
		}
		if o.WebhookURL == "" {
			return o, fmt.Errorf("--notify-webhook requires a URL or SNUGLAI_WEBHOOK_URL")
		}
	}
	if email {
		if strings.TrimSpace(emailTo) == "" {
			return o, fmt.Errorf("--notify-email requires --email-to")
		}
		if strings.TrimSpace(getenv("SNUGLAI_SMTP_HOST")) == "" || strings.TrimSpace(getenv("SNUGLAI_SMTP_FROM")) == "" {
			return o, fmt.Errorf("--notify-email requires SNUGLAI_SMTP_HOST and SNUGLAI_SMTP_FROM")
		}
	}
	return o, nil
}

// Send delivers every enabled channel. htmlPath may be empty.
func Send(r *model.Report, o Options, htmlPath string) error {
	if !o.Enabled() {
		return nil
	}
	if !ShouldSend(r, o.OnChange) {
		return errSkipped
	}
	sum := BuildSummaryNotice(r, o.UpdateNotice)
	var errs []string
	if o.Slack {
		if err := PostSlack(o.SlackURL, sum); err != nil {
			errs = append(errs, "slack: "+err.Error())
		}
	}
	if o.Webhook {
		if err := PostWebhook(o.WebhookURL, sum); err != nil {
			errs = append(errs, "webhook: "+err.Error())
		}
	}
	if o.Email {
		if err := SendEmail(o.EmailTo, sum, htmlPath); err != nil {
			errs = append(errs, "email: "+err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

type skipError struct{}

func (skipError) Error() string {
	return "notification skipped: no new findings and score did not decrease"
}

var errSkipped = skipError{}

// Skipped reports whether err is the --notify-on-change suppression.
func Skipped(err error) bool {
	_, ok := err.(skipError)
	return ok
}

// DiffLine is a short baseline sentence for logs.
func DiffLine(r *model.Report) string {
	if r.BaselineDiff == nil {
		return ""
	}
	return report.SummaryLine(r.BaselineDiff)
}
