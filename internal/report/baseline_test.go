package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"snuglai-scan/internal/model"
)

func mkf(id string, sev model.Severity, rule, path, title string) model.Finding {
	return model.Finding{ID: id, Rule: rule, Check: strings.SplitN(rule, ".", 2)[0], Severity: sev, Title: title, Path: path}
}

func mkrep(version, host string, fs ...model.Finding) *model.Report {
	r := &model.Report{Schema: "snuglai-scan/1", Tool: "snuglai-scan", Version: version, StartedAt: "2026-12-01T10:00:00-06:00", Host: model.Host{Hostname: host}, Findings: fs}
	r.Finalize()
	return r
}

func TestCompareBaseline(t *testing.T) {
	base := mkrep("0.2.8", "mac",
		mkf("", model.Medium, "secret.openai", "~/.config/litellm/router.env", "Plaintext OpenAI key"),
		mkf("", model.High, "service.open-webui", "tcp/3000", "Open WebUI exposed"),
		mkf("", model.Medium, "vuln.LITELLM-002", "", "LiteLLM old"),
	)
	// current: the OpenAI key is fixed, Open WebUI stays (with a different AIR number), a new skill finding appears
	cur := mkrep("0.2.9", "mac",
		mkf("", model.Critical, "skill.credential-theft", "~/.claude/skills/x/a.sh", "Skill steals cookies"),
		mkf("", model.High, "service.open-webui", "tcp/3000", "Open WebUI exposed"),
		mkf("", model.Low, "vuln.LITELLM-002", "", "LiteLLM old"),
	)
	d := Compare(cur, base, "prev.json")
	if d.NewCount != 1 || d.New[0].Rule != "skill.credential-theft" {
		t.Errorf("new: %+v", d.New)
	}
	if d.FixedCount != 1 || d.Fixed[0].Rule != "secret.openai" {
		t.Errorf("fixed: %+v", d.Fixed)
	}
	if d.UnchangedCount != 2 {
		t.Errorf("unchanged: %+v", d.Unchanged)
	}
	for _, u := range d.Unchanged {
		if u.Rule == "vuln.LITELLM-002" && u.PreviousSeverity != "medium" {
			t.Errorf("severity change not recorded: %+v", u)
		}
	}
	if d.PreviousScore != base.Score || d.CurrentScore != cur.Score || d.ScoreDelta != cur.Score-base.Score {
		t.Errorf("scores: %+v", d)
	}
	if d.BaselineVersion != "0.2.8" || d.BaselineDate != base.StartedAt {
		t.Errorf("baseline meta: %+v", d)
	}
	if len(d.Warnings) != 0 {
		t.Errorf("unexpected warnings: %v", d.Warnings)
	}
	line := SummaryLine(d)
	if !strings.Contains(line, "1 new, 1 fixed, 2 unchanged") || !strings.Contains(line, "2026-12-01") {
		t.Errorf("summary line: %s", line)
	}
}

func TestCompareIgnoresSequenceIDsAndHandlesDuplicates(t *testing.T) {
	a := mkf("AIR-001", model.High, "secret.openai", "~/.a", "Plaintext OpenAI key")
	b := mkf("AIR-009", model.High, "secret.openai", "~/.a", "Plaintext OpenAI key")
	base := mkrep("0.2.8", "h", a, mkf("", model.High, "secret.openai", "~/.a", "Plaintext OpenAI key"))
	cur := mkrep("0.2.9", "other", b)
	d := Compare(cur, base, "p")
	if d.UnchangedCount != 1 || d.FixedCount != 1 || d.NewCount != 0 {
		t.Errorf("duplicates: new=%d fixed=%d unchanged=%d", d.NewCount, d.FixedCount, d.UnchangedCount)
	}
	if len(d.Warnings) != 1 || !strings.Contains(d.Warnings[0], "different computer") {
		t.Errorf("host warning missing: %v", d.Warnings)
	}
}

func TestBaselineRenderingAndOmission(t *testing.T) {
	base := mkrep("0.2.8", "mac", mkf("", model.Medium, "secret.openai", "~/.x", "Plaintext OpenAI key"))
	cur := mkrep("0.2.9", "mac", mkf("", model.High, "service.open-webui", "tcp/3000", "Open WebUI exposed"))
	j, _ := JSON(cur)
	h, _ := HTML(cur)
	var tx strings.Builder
	Text(&tx, cur, false, "", "")
	if strings.Contains(string(j), "baseline_diff") || strings.Contains(string(h), "Changes since baseline") || strings.Contains(tx.String(), "Changes since baseline") {
		t.Error("baseline section present without --baseline")
	}
	cur.BaselineDiff = Compare(cur, base, "prev.json")
	j, _ = JSON(cur)
	h, _ = HTML(cur)
	tx.Reset()
	Text(&tx, cur, false, "", "")
	var parsed struct {
		Diff *model.BaselineDiff `json:"baseline_diff"`
	}
	if err := json.Unmarshal(j, &parsed); err != nil || parsed.Diff == nil {
		t.Fatalf("json baseline_diff missing: %v", err)
	}
	if parsed.Diff.NewCount != 1 || parsed.Diff.FixedCount != 1 {
		t.Errorf("json diff counts: %+v", parsed.Diff)
	}
	for _, want := range []string{"Changes since baseline", ">new</span>", ">fixed</span>", "prev.json", "Fixed since baseline"} {
		if !strings.Contains(string(h), want) {
			t.Errorf("HTML lacks %q", want)
		}
	}
	if !strings.Contains(tx.String(), "Changes since baseline") || !strings.Contains(tx.String(), "FIXED") {
		t.Errorf("terminal summary lacks diff:\n%s", tx.String())
	}
}

func TestLoadBaselineValidation(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.json")
	b, _ := JSON(mkrep("0.2.8", "mac"))
	_ = os.WriteFile(good, b, 0o600)
	if r, err := LoadBaseline(good); err != nil || r.Version != "0.2.8" {
		t.Errorf("good baseline: %v", err)
	}
	bad := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(bad, []byte(`{"hello": 1}`), 0o600)
	if _, err := LoadBaseline(bad); err == nil {
		t.Error("non-report JSON accepted")
	}
	if _, err := LoadBaseline(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("missing file accepted")
	}
}
