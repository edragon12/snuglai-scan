package notify

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveSlackPDFRequiresEnv(t *testing.T) {
	_, err := ResolveSlackPDF(true, func(string) string { return "" })
	if err == nil || !strings.Contains(err.Error(), "SNUGLAI_SLACK_BOT_TOKEN") {
		t.Fatalf("missing token: %v", err)
	}
	_, err = ResolveSlackPDF(true, func(k string) string {
		if k == "SNUGLAI_SLACK_BOT_TOKEN" {
			return "xoxb-test-token"
		}
		return ""
	})
	if err == nil || !strings.Contains(err.Error(), "SNUGLAI_SLACK_CHANNEL") {
		t.Fatalf("missing channel: %v", err)
	}
	o, err := ResolveSlackPDF(true, func(k string) string {
		switch k {
		case "SNUGLAI_SLACK_BOT_TOKEN":
			return "xoxb-test-token"
		case "SNUGLAI_SLACK_CHANNEL":
			return "C123"
		}
		return ""
	})
	if err != nil || o.Token != "xoxb-test-token" || o.Channel != "C123" {
		t.Fatalf("resolve: %+v %v", o, err)
	}
	if strings.Contains(errString(err), "xoxb-test-token") {
		t.Fatal("token leaked into error")
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestUploadSlackPDFExternalFlow(t *testing.T) {
	token := "xoxb-unit-test-token-do-not-log"
	var gotAuth, gotComment, gotChannel, uploaded string
	var completeBody []byte
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()

	mux.HandleFunc("/api/files.getUploadURLExternal", func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if err := r.ParseForm(); err != nil {
			t.Errorf("form: %v", err)
		}
		if r.Form.Get("filename") == "" || r.Form.Get("length") == "" {
			t.Errorf("missing filename/length: %v", r.Form)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true, "upload_url": srv.URL + "/upload", "file_id": "F123",
		})
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		uploaded = string(b)
		if r.Header.Get("Authorization") != "" {
			t.Error("upload URL POST must not send the bot token")
		}
		w.WriteHeader(200)
	})
	mux.HandleFunc("/api/files.completeUploadExternal", func(w http.ResponseWriter, r *http.Request) {
		completeBody, _ = io.ReadAll(r.Body)
		var payload struct {
			ChannelID      string `json:"channel_id"`
			InitialComment string `json:"initial_comment"`
			Files          []struct {
				ID    string `json:"id"`
				Title string `json:"title"`
			} `json:"files"`
		}
		if err := json.Unmarshal(completeBody, &payload); err != nil {
			t.Errorf("complete JSON: %v", err)
		}
		gotChannel = payload.ChannelID
		gotComment = payload.InitialComment
		if len(payload.Files) != 1 || payload.Files[0].ID != "F123" {
			t.Errorf("files: %+v", payload.Files)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})

	prev := slackAPIBase
	slackAPIBase = srv.URL + "/api"
	defer func() { slackAPIBase = prev }()

	dir := t.TempDir()
	pdf := filepath.Join(dir, "report.pdf")
	if err := os.WriteFile(pdf, []byte("%PDF-1.4 fake pdf bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := sampleReport()
	if err := UploadSlackPDF(rep, SlackPDFOptions{Enabled: true, Token: token, Channel: "C999"}, pdf, ""); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer "+token {
		t.Fatalf("auth header: %q", gotAuth)
	}
	if uploaded != "%PDF-1.4 fake pdf bytes" {
		t.Fatalf("uploaded bytes: %q", uploaded)
	}
	if gotChannel != "C999" {
		t.Fatalf("channel: %q", gotChannel)
	}
	if !strings.Contains(gotComment, "demo-laptop") || !strings.Contains(gotComment, "42") {
		t.Fatalf("initial_comment: %q", gotComment)
	}
	if strings.Contains(gotComment, planted) || strings.Contains(string(completeBody), planted) {
		t.Fatal("secret leaked into Slack PDF upload")
	}
	if strings.Contains(gotComment, token) || strings.Contains(string(completeBody), token) {
		t.Fatal("bot token leaked into Slack payload")
	}
}

func TestUploadSlackPDFMapsAPIErrors(t *testing.T) {
	cases := []struct {
		code, want string
	}{
		{"missing_scope", "missing_scope"},
		{"not_in_channel", "not_in_channel"},
		{"invalid_auth", "invalid_auth"},
	}
	for _, tc := range cases {
		t.Run(tc.code, func(t *testing.T) {
			mux := http.NewServeMux()
			srv := httptest.NewServer(mux)
			defer srv.Close()
			mux.HandleFunc("/api/files.getUploadURLExternal", func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": tc.code, "needed": "files:write"})
			})
			prev := slackAPIBase
			slackAPIBase = srv.URL + "/api"
			defer func() { slackAPIBase = prev }()

			dir := t.TempDir()
			pdf := filepath.Join(dir, "report.pdf")
			if err := os.WriteFile(pdf, []byte("%PDF-1.4"), 0o600); err != nil {
				t.Fatal(err)
			}
			token := "xoxb-secret-token-value"
			err := UploadSlackPDF(sampleReport(), SlackPDFOptions{Enabled: true, Token: token, Channel: "C1"}, pdf, "")
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q missing %q", err, tc.want)
			}
			if strings.Contains(err.Error(), token) {
				t.Fatalf("token leaked in error: %v", err)
			}
		})
	}
}

func TestSlackPDFHonorsOnChangeSkip(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(200)
	}))
	defer srv.Close()
	prev := slackAPIBase
	slackAPIBase = srv.URL
	defer func() { slackAPIBase = prev }()

	dir := t.TempDir()
	pdf := filepath.Join(dir, "report.pdf")
	if err := os.WriteFile(pdf, []byte("%PDF-1.4"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := sampleReport()
	r.BaselineDiff.NewCount = 0
	r.BaselineDiff.CurrentScore = r.BaselineDiff.PreviousScore
	err := SendSlackPDF(r, SlackPDFOptions{Enabled: true, Token: "xoxb-test", Channel: "C1"}, pdf, "", true)
	if !Skipped(err) {
		t.Fatalf("want skip, got %v", err)
	}
	if called {
		t.Fatal("suppressed PDF upload still posted")
	}
}
