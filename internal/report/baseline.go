package report

// v0.2.9: baseline diff. --baseline <prev.json> compares this scan with an earlier JSON report.
// Findings are matched by rule, check, path and title, never by the AIR-nnn sequence numbers,
// which change from scan to scan.

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"snuglai-scan/internal/model"
)

const maxBaselineBytes = 64 << 20

// LoadBaseline reads and validates a previous JSON report.
func LoadBaseline(path string) (*model.Report, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if st.Size() > maxBaselineBytes {
		return nil, fmt.Errorf("%s is larger than %d MB", path, maxBaselineBytes>>20)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r model.Report
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("%s is not a snuglai-scan JSON report: %v", path, err)
	}
	if r.Tool != "snuglai-scan" || !strings.HasPrefix(r.Schema, "snuglai-scan/") {
		return nil, fmt.Errorf("%s is not a snuglai-scan JSON report (tool %q, schema %q)", path, r.Tool, r.Schema)
	}
	return &r, nil
}

func diffKey(f model.Finding) string {
	return f.Rule + "\x00" + f.Check + "\x00" + strings.ReplaceAll(strings.TrimSpace(f.Path), "\\", "/") + "\x00" + strings.TrimSpace(f.Title)
}

func item(f model.Finding) model.DiffItem {
	return model.DiffItem{ID: f.ID, Rule: f.Rule, Check: f.Check, Severity: strings.ToLower(f.Severity.String()), Title: f.Title, Path: f.Path}
}

// Compare builds the diff of cur against base. Findings with the same key are paired in order,
// so duplicates are handled one to one.
func Compare(cur, base *model.Report, baselinePath string) *model.BaselineDiff {
	d := &model.BaselineDiff{
		BaselineFile: baselinePath, BaselineDate: base.StartedAt, BaselineVersion: base.Version, BaselineHost: base.Host.Hostname,
		PreviousScore: base.Score, CurrentScore: cur.Score, ScoreDelta: cur.Score - base.Score,
		PreviousGrade: base.Grade, CurrentGrade: cur.Grade,
		New: []model.DiffItem{}, Fixed: []model.DiffItem{}, Unchanged: []model.DiffItem{},
	}
	prev := map[string][]model.Finding{}
	for _, f := range base.Findings {
		k := diffKey(f)
		prev[k] = append(prev[k], f)
	}
	for _, f := range cur.Findings {
		k := diffKey(f)
		if q := prev[k]; len(q) > 0 {
			old := q[0]
			prev[k] = q[1:]
			it := item(f)
			if old.Severity != f.Severity {
				it.PreviousSeverity = strings.ToLower(old.Severity.String())
			}
			d.Unchanged = append(d.Unchanged, it)
			continue
		}
		d.New = append(d.New, item(f))
	}
	for _, q := range prev {
		for _, f := range q {
			d.Fixed = append(d.Fixed, item(f))
		}
	}
	bySev := func(s []model.DiffItem) {
		sort.SliceStable(s, func(i, j int) bool {
			a, _ := model.ParseSeverity(s[i].Severity)
			b, _ := model.ParseSeverity(s[j].Severity)
			if a != b {
				return a > b
			}
			if s[i].Rule != s[j].Rule {
				return s[i].Rule < s[j].Rule
			}
			return s[i].Path < s[j].Path
		})
	}
	bySev(d.New)
	bySev(d.Fixed)
	bySev(d.Unchanged)
	d.NewCount, d.FixedCount, d.UnchangedCount = len(d.New), len(d.Fixed), len(d.Unchanged)
	if base.Host.Hostname != "" && cur.Host.Hostname != "" && base.Host.Hostname != cur.Host.Hostname {
		d.Warnings = append(d.Warnings, fmt.Sprintf("the baseline was made on a different computer (%s, this scan: %s)", base.Host.Hostname, cur.Host.Hostname))
	}
	if base.Coverage.Partial {
		d.Warnings = append(d.Warnings, "the baseline report is partial (its scan timed out), so some 'new' findings may only be newly covered")
	}
	if cur.Coverage.Partial {
		d.Warnings = append(d.Warnings, "this report is partial (the scan timed out), so some 'fixed' findings may only be unchecked")
	}
	return d
}

// SummaryLine is the one-line terminal summary of a diff.
func SummaryLine(d *model.BaselineDiff) string {
	date := d.BaselineDate
	if len(date) >= 10 {
		date = date[:10]
	}
	delta := fmt.Sprintf("%+d", d.ScoreDelta)
	if d.ScoreDelta == 0 {
		delta = "no change"
	}
	return fmt.Sprintf("Changes since baseline (%s, snuglai-scan v%s): %d new, %d fixed, %d unchanged; score %d -> %d (%s)",
		date, d.BaselineVersion, d.NewCount, d.FixedCount, d.UnchangedCount, d.PreviousScore, d.CurrentScore, delta)
}

// NewIDs maps current finding IDs that are new since the baseline.
func NewIDs(d *model.BaselineDiff) map[string]bool {
	m := map[string]bool{}
	if d == nil {
		return m
	}
	for _, it := range d.New {
		m[it.ID] = true
	}
	return m
}
