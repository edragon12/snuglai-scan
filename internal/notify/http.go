package notify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

var httpClient = &http.Client{Timeout: 10 * time.Second}

// PostSlack sends a Slack incoming-webhook payload.
func PostSlack(url string, s Summary) error {
	body, err := json.Marshal(map[string]string{"text": s.Text})
	if err != nil {
		return err
	}
	return postJSON(url, body)
}

// PostWebhook sends a JSON summary compatible with Discord, Teams, n8n, and custom receivers.
func PostWebhook(url string, s Summary) error {
	body, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return postJSON(url, body)
}

func postJSON(url string, body []byte) error {
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "snuglai-scan")
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}
