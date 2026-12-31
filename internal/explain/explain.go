// Package explain adds an opt-in plain-English rewrite of critical and high
// findings using a model already installed in the user's local Ollama.
// Deterministic rules still decide every finding, severity, and score.
package explain

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"snuglai-scan/internal/model"
)

const (
	DefaultPerFinding = 20 * time.Second
	DefaultBudget     = 90 * time.Second
	listTimeout       = 5 * time.Second
)

// Options controls one --explain pass.
type Options struct {
	Host       string        // --explain-host, or empty to read OLLAMA_HOST / default
	Model      string        // --explain-model
	PerFinding time.Duration // 0 = DefaultPerFinding
	Budget     time.Duration // 0 = DefaultBudget
	Getenv     func(string) string
}

// Result is the single stderr note plus how many findings received an explanation.
type Result struct {
	Note      string
	Model     string
	Explained int
	Eligible  int
}

// Apply rewrites critical and high findings in place. It never adds, removes,
// reorders, or re-scores findings. On any failure the report is left without
// explanations and Note is a single stderr line.
func Apply(r *model.Report, opt Options) Result {
	if r == nil {
		return Result{Note: "snuglai-scan: --explain skipped: no report"}
	}
	if opt.Getenv == nil {
		opt.Getenv = os.Getenv
	}
	if opt.PerFinding <= 0 {
		opt.PerFinding = DefaultPerFinding
	}
	if opt.Budget <= 0 {
		opt.Budget = DefaultBudget
	}

	rawHost := strings.TrimSpace(opt.Host)
	if rawHost == "" {
		rawHost = strings.TrimSpace(opt.Getenv("OLLAMA_HOST"))
	}
	base, err := ResolveBaseURL(rawHost)
	if err != nil {
		return Result{Note: "snuglai-scan: --explain skipped: " + err.Error() + "; the report was written without explanations"}
	}

	eligible := 0
	for _, f := range r.Findings {
		if f.Severity >= model.High {
			eligible++
		}
	}
	res := Result{Eligible: eligible}

	ctx, cancel := context.WithTimeout(context.Background(), opt.Budget)
	defer cancel()

	client := newOllamaClient(base, opt.PerFinding)
	listCtx, listCancel := context.WithTimeout(ctx, listTimeout)
	installed, err := client.listModels(listCtx)
	listCancel()
	if err != nil {
		res.Note = "snuglai-scan: --explain skipped: Ollama is not reachable on " + displayHost(base) + " (" + shortErr(err) + "); the report was written without explanations"
		return res
	}
	modelName, err := pickModel(installed, strings.TrimSpace(opt.Model))
	if err != nil {
		res.Note = "snuglai-scan: --explain skipped: " + err.Error() + "; the report was written without explanations"
		return res
	}
	res.Model = modelName

	deadline, _ := ctx.Deadline()
	var drops []string
	attempted := 0
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.Severity < model.High {
			continue
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			break
		}
		remain := time.Until(deadline)
		if remain <= 0 {
			break
		}
		per := opt.PerFinding
		if remain < per {
			per = remain
		}
		findCtx, findCancel := context.WithTimeout(ctx, per)
		text, chatErr := client.chat(findCtx, modelName, BuildPrompt(*f))
		findCancel()
		attempted++
		if chatErr != nil {
			drops = append(drops, dropReason(chatErr))
			continue
		}
		clean, reason := ValidateExplanationReason(text, AllowedFixText(*f))
		if reason != "" {
			drops = append(drops, reason)
			continue
		}
		f.Explanation = clean
		f.ExplanationModel = modelName
		res.Explained++
	}
	if leftover := res.Eligible - attempted; leftover > 0 {
		for i := 0; i < leftover; i++ {
			drops = append(drops, "timed out")
		}
	}

	res.Note = formatExplainNote(modelName, res.Explained, res.Eligible, drops)
	return res
}

func formatExplainNote(modelName string, explained, eligible int, drops []string) string {
	note := fmt.Sprintf("snuglai-scan: --explain used local model %s for %d of %d critical/high findings", modelName, explained, eligible)
	if len(drops) == 0 {
		return note
	}
	order := make([]string, 0, len(drops))
	counts := map[string]int{}
	for _, reason := range drops {
		reason = strings.TrimSpace(reason)
		if reason == "" {
			reason = "unusable model reply"
		}
		if counts[reason] == 0 {
			order = append(order, reason)
		}
		counts[reason]++
	}
	if len(order) == 1 {
		return note + fmt.Sprintf("; dropped %d: %s", len(drops), order[0])
	}
	parts := make([]string, 0, len(order))
	for _, reason := range order {
		parts = append(parts, fmt.Sprintf("%d %s", counts[reason], reason))
	}
	return note + fmt.Sprintf("; dropped %d: %s", len(drops), strings.Join(parts, ", "))
}

func displayHost(base string) string {
	return strings.TrimPrefix(base, "http://")
}

func shortErr(err error) string {
	s := err.Error()
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}
