package notify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"snuglai-scan/internal/model"
)

// slackAPIBase is the Slack Web API root. Tests override it; production never does.
var slackAPIBase = "https://slack.com/api"

var slackUploadClient = &http.Client{Timeout: 30 * time.Second}

// SlackPDFOptions is the opt-in bot-token upload, independent of the incoming webhook.
type SlackPDFOptions struct {
	Enabled bool
	Token   string
	Channel string
}

// ResolveSlackPDF reads the bot token and channel from the environment.
// The token is never included in the returned error.
func ResolveSlackPDF(enabled bool, getenv func(string) string) (SlackPDFOptions, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	o := SlackPDFOptions{Enabled: enabled}
	if !enabled {
		return o, nil
	}
	o.Token = strings.TrimSpace(getenv("SNUGLAI_SLACK_BOT_TOKEN"))
	o.Channel = strings.TrimSpace(getenv("SNUGLAI_SLACK_CHANNEL"))
	if o.Token == "" {
		return o, fmt.Errorf("--slack-pdf requires SNUGLAI_SLACK_BOT_TOKEN (bot token with files:write)")
	}
	if o.Channel == "" {
		return o, fmt.Errorf("--slack-pdf requires SNUGLAI_SLACK_CHANNEL (channel ID)")
	}
	return o, nil
}

// SendSlackPDF uploads the PDF unless --notify-on-change suppresses it.
// The incoming-webhook text notification is a separate path and is not used here.
func SendSlackPDF(r *model.Report, o SlackPDFOptions, pdfPath, updateNotice string, onChange bool) error {
	if !o.Enabled {
		return nil
	}
	if !ShouldSend(r, onChange) {
		return errSkipped
	}
	return UploadSlackPDF(r, o, pdfPath, updateNotice)
}

// UploadSlackPDF uploads pdfPath with Slack's external upload flow:
// files.getUploadURLExternal, POST the bytes, files.completeUploadExternal.
func UploadSlackPDF(r *model.Report, o SlackPDFOptions, pdfPath, updateNotice string) error {
	if !o.Enabled {
		return nil
	}
	if strings.TrimSpace(pdfPath) == "" {
		return fmt.Errorf("slack pdf: no PDF report to upload")
	}
	data, err := os.ReadFile(pdfPath)
	if err != nil {
		return fmt.Errorf("slack pdf: reading report: %w", err)
	}
	if len(data) == 0 {
		return fmt.Errorf("slack pdf: report is empty")
	}
	sum := BuildSummaryNotice(r, updateNotice)
	filename := filepath.Base(pdfPath)
	uploadURL, fileID, err := slackGetUploadURL(o.Token, filename, len(data))
	if err != nil {
		return err
	}
	if err := slackPostFile(uploadURL, data); err != nil {
		return err
	}
	return slackCompleteUpload(o.Token, o.Channel, fileID, filename, sum.Text)
}

func slackGetUploadURL(token, filename string, length int) (uploadURL, fileID string, err error) {
	form := url.Values{}
	form.Set("filename", filename)
	form.Set("length", strconv.Itoa(length))
	body, err := slackAPIPost(token, "files.getUploadURLExternal", "application/x-www-form-urlencoded", []byte(form.Encode()))
	if err != nil {
		return "", "", err
	}
	var resp struct {
		OK        bool   `json:"ok"`
		Error     string `json:"error"`
		Needed    string `json:"needed"`
		UploadURL string `json:"upload_url"`
		FileID    string `json:"file_id"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", "", fmt.Errorf("slack pdf: getUploadURLExternal: invalid JSON response")
	}
	if !resp.OK {
		return "", "", slackAPIError("files.getUploadURLExternal", resp.Error, resp.Needed)
	}
	if resp.UploadURL == "" || resp.FileID == "" {
		return "", "", fmt.Errorf("slack pdf: getUploadURLExternal: missing upload_url or file_id")
	}
	return resp.UploadURL, resp.FileID, nil
}

func slackPostFile(uploadURL string, data []byte) error {
	req, err := http.NewRequest(http.MethodPost, uploadURL, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("slack pdf: upload: %w", err)
	}
	req.Header.Set("Content-Type", "application/pdf")
	req.Header.Set("User-Agent", "snuglai-scan")
	resp, err := slackUploadClient.Do(req)
	if err != nil {
		return fmt.Errorf("slack pdf: upload: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("slack pdf: upload: HTTP %d", resp.StatusCode)
	}
	return nil
}

func slackCompleteUpload(token, channel, fileID, title, comment string) error {
	payload, err := json.Marshal(map[string]any{
		"files":           []map[string]string{{"id": fileID, "title": title}},
		"channel_id":      channel,
		"initial_comment": comment,
	})
	if err != nil {
		return err
	}
	body, err := slackAPIPost(token, "files.completeUploadExternal", "application/json; charset=utf-8", payload)
	if err != nil {
		return err
	}
	var resp struct {
		OK     bool   `json:"ok"`
		Error  string `json:"error"`
		Needed string `json:"needed"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return fmt.Errorf("slack pdf: completeUploadExternal: invalid JSON response")
	}
	if !resp.OK {
		return slackAPIError("files.completeUploadExternal", resp.Error, resp.Needed)
	}
	return nil
}

func slackAPIPost(token, method, contentType string, body []byte) ([]byte, error) {
	endpoint := strings.TrimRight(slackAPIBase, "/") + "/" + method
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("slack pdf: %s: %w", method, err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "snuglai-scan")
	resp, err := slackUploadClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("slack pdf: %s: %s", method, redactToken(err.Error(), token))
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("slack pdf: %s: reading response: %w", method, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("slack pdf: %s: HTTP %d", method, resp.StatusCode)
	}
	return b, nil
}

func slackAPIError(method, code, needed string) error {
	code = strings.TrimSpace(code)
	switch code {
	case "invalid_auth", "not_authed", "token_revoked", "token_expired", "account_inactive":
		return fmt.Errorf("slack pdf: %s: Slack rejected the bot token (%s). Check SNUGLAI_SLACK_BOT_TOKEN", method, code)
	case "missing_scope":
		msg := "slack pdf: " + method + ": bot token is missing a required scope (missing_scope); files:write is required"
		if needed != "" {
			msg += " (needed: " + needed + ")"
		}
		return fmt.Errorf("%s", msg)
	case "not_in_channel":
		return fmt.Errorf("slack pdf: %s: the bot is not in the channel (not_in_channel). Invite the bot to SNUGLAI_SLACK_CHANNEL", method)
	case "channel_not_found", "invalid_channel":
		return fmt.Errorf("slack pdf: %s: channel not found (%s). Check SNUGLAI_SLACK_CHANNEL", method, code)
	case "":
		return fmt.Errorf("slack pdf: %s: Slack returned ok=false", method)
	default:
		return fmt.Errorf("slack pdf: %s: %s", method, code)
	}
}

func redactToken(s, token string) string {
	if token == "" {
		return s
	}
	return strings.ReplaceAll(s, token, "[redacted]")
}
