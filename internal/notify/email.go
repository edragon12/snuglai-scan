package notify

import (
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// SMTPConfig is read strictly from environment variables.
type SMTPConfig struct {
	Host, Port, User, Pass, From string
}

func SMTPFromEnv(getenv func(string) string) SMTPConfig {
	if getenv == nil {
		getenv = os.Getenv
	}
	port := strings.TrimSpace(getenv("SNUGLAI_SMTP_PORT"))
	if port == "" {
		port = "587"
	}
	return SMTPConfig{
		Host: strings.TrimSpace(getenv("SNUGLAI_SMTP_HOST")),
		Port: port,
		User: getenv("SNUGLAI_SMTP_USER"),
		Pass: getenv("SNUGLAI_SMTP_PASS"),
		From: strings.TrimSpace(getenv("SNUGLAI_SMTP_FROM")),
	}
}

// BuildEmail assembles a multipart/mixed message with a text summary and an
// optional HTML report attachment. The SMTP password is never written into the message.
func BuildEmail(from, to, subject, textBody, htmlPath string) ([]byte, error) {
	boundary := "snuglai-scan-" + strconv.FormatInt(time.Now().UnixNano(), 16)
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", from)
	fmt.Fprintf(&b, "To: %s\r\n", to)
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", subject))
	b.WriteString("MIME-Version: 1.0\r\n")
	fmt.Fprintf(&b, "Content-Type: multipart/mixed; boundary=%s\r\n", boundary)
	b.WriteString("\r\n")
	fmt.Fprintf(&b, "--%s\r\n", boundary)
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	b.WriteString("Content-Transfer-Encoding: 8bit\r\n\r\n")
	b.WriteString(strings.ReplaceAll(textBody, "\n", "\r\n"))
	b.WriteString("\r\n")
	if htmlPath != "" {
		html, err := os.ReadFile(htmlPath)
		if err != nil {
			return nil, err
		}
		name := filepath.Base(htmlPath)
		fmt.Fprintf(&b, "--%s\r\n", boundary)
		fmt.Fprintf(&b, "Content-Type: text/html; charset=utf-8; name=%q\r\n", name)
		b.WriteString("Content-Transfer-Encoding: base64\r\n")
		fmt.Fprintf(&b, "Content-Disposition: attachment; filename=%q\r\n\r\n", name)
		enc := base64.StdEncoding.EncodeToString(html)
		for i := 0; i < len(enc); i += 76 {
			j := i + 76
			if j > len(enc) {
				j = len(enc)
			}
			b.WriteString(enc[i:j])
			b.WriteString("\r\n")
		}
	}
	fmt.Fprintf(&b, "--%s--\r\n", boundary)
	return []byte(b.String()), nil
}

// SendEmail delivers the summary using net/smtp. Port 465 uses implicit TLS;
// other ports try STARTTLS when the server advertises it.
func SendEmail(to string, s Summary, htmlPath string) error {
	cfg := SMTPFromEnv(os.Getenv)
	if cfg.Host == "" || cfg.From == "" {
		return fmt.Errorf("SNUGLAI_SMTP_HOST and SNUGLAI_SMTP_FROM are required")
	}
	subject := fmt.Sprintf("Snuglai AI Risk Audit: %s scored %d/100 (%s)", s.Host, s.Score, s.Grade)
	msg, err := BuildEmail(cfg.From, to, subject, s.Text, htmlPath)
	if err != nil {
		return err
	}
	addr := net.JoinHostPort(cfg.Host, cfg.Port)
	if cfg.Port == "465" {
		return sendImplicitTLS(addr, cfg, to, msg)
	}
	return sendSTARTTLS(addr, cfg, to, msg)
}

func sendSTARTTLS(addr string, cfg SMTPConfig, to string, msg []byte) error {
	c, err := smtp.Dial(addr)
	if err != nil {
		return err
	}
	defer c.Close()
	if ok, _ := c.Extension("STARTTLS"); ok {
		if err := c.StartTLS(&tls.Config{ServerName: cfg.Host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	}
	return finishSMTP(c, cfg, to, msg)
}

func sendImplicitTLS(addr string, cfg SMTPConfig, to string, msg []byte) error {
	conn, err := tls.Dial("tcp", addr, &tls.Config{ServerName: cfg.Host, MinVersion: tls.VersionTLS12})
	if err != nil {
		return err
	}
	c, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	return finishSMTP(c, cfg, to, msg)
}

func finishSMTP(c *smtp.Client, cfg SMTPConfig, to string, msg []byte) error {
	if cfg.User != "" {
		auth := smtp.PlainAuth("", cfg.User, cfg.Pass, cfg.Host)
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	if err := c.Mail(cfg.From); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}
