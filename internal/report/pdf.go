package report

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/go-pdf/fpdf"

	"snuglai-scan/internal/model"
	"snuglai-scan/internal/redact"
)

const (
	pdfLeft   = 16.0
	pdfRight  = 16.0
	pdfTop    = 16.0
	pdfBottom = 18.0
)

// PDF renders the same finding content as the HTML report: score and grade,
// findings ranked by severity with title, evidence location, impact and fix,
// plus any --explain text. Every string is passed through the same redaction
// and IPv6 hiding used by the HTML report. Compression is left off so a leak
// check can search the PDF bytes for a planted secret.
func PDF(r *model.Report) ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("nil report")
	}
	doc := fpdf.New("P", "mm", "A4", "")
	doc.SetCompression(false)
	doc.SetTitle("Snuglai AI Risk Audit", false)
	doc.SetAuthor("Snuglai", false)
	doc.SetCreator("snuglai-scan", false)
	doc.SetMargins(pdfLeft, pdfTop, pdfRight)
	doc.SetAutoPageBreak(true, pdfBottom)
	tr := doc.UnicodeTranslatorFromDescriptor("")
	safe := func(s string) string {
		s = redact.Scrub(s)
		if !r.ShowIPv6 {
			s = hideV6Loopback(s)
			s = hideV6Literals(s, allowedV6(r))
		}
		return tr(s)
	}
	pageW, _ := doc.GetPageSize()
	width := pageW - pdfLeft - pdfRight

	doc.SetFooterFunc(func() {
		doc.SetY(-12)
		doc.SetFont("Helvetica", "", 8)
		doc.SetTextColor(88, 98, 116)
		doc.CellFormat(width, 6, safe("Prepared by Snuglai · snuglai.com  |  Confidential  |  Secret values are never shown"), "", 0, "C", false, 0, "")
		doc.SetTextColor(28, 34, 48)
	})

	doc.AddPage()
	logoDrawn := false
	const logoSize = 12.0
	if len(logoPNG) > 0 {
		opt := fpdf.ImageOptions{ImageType: "PNG", ReadDpi: true}
		_ = doc.RegisterImageOptionsReader("snuglai-logo", opt, bytes.NewReader(logoPNG))
		if doc.Err() {
			doc.ClearError()
		} else {
			doc.ImageOptions("snuglai-logo", pdfLeft, pdfTop, logoSize, logoSize, false, opt, 0, "")
			doc.SetXY(pdfLeft+logoSize+3, pdfTop)
			logoDrawn = true
		}
	}
	doc.SetFont("Helvetica", "B", 18)
	doc.SetTextColor(2, 12, 39)
	titleW := width
	if logoDrawn {
		titleW = width - logoSize - 3
	}
	doc.CellFormat(titleW, 8, safe("Snuglai AI Risk Audit"), "", 1, "L", false, 0, "")
	// The title sits beside the logo; the subtitle is full width, so start it
	// below the logo instead of letting the logo cover the first words.
	if logoDrawn {
		logoBottom := pdfTop + logoSize
		if doc.GetY() < logoBottom+1.5 {
			doc.SetY(logoBottom + 1.5)
		}
	}
	doc.SetX(pdfLeft)
	doc.SetFont("Helvetica", "", 10)
	doc.SetTextColor(88, 98, 116)
	sub := "Endpoint security review of AI tools, services, keys and assistant settings"
	if r.Client != "" {
		sub = "Prepared for " + r.Client
	}
	doc.MultiCell(width, 5, safe(sub), "", "L", false)
	doc.Ln(2)

	doc.SetTextColor(28, 34, 48)
	doc.SetFont("Helvetica", "", 10)
	date := r.StartedAt
	if len(date) >= 10 {
		date = date[:10]
	}
	meta := []string{
		fmt.Sprintf("Computer: %s (%s/%s)", r.Host.Hostname, r.Host.OS, r.Host.Arch),
		fmt.Sprintf("Scan date: %s", date),
		fmt.Sprintf("Scanner: snuglai-scan v%s", r.Version),
	}
	if r.Client != "" {
		meta = append([]string{"Client: " + r.Client}, meta...)
	}
	if r.PreparedBy != "" {
		meta = append(meta, "Prepared by: "+r.PreparedBy)
	}
	for _, line := range meta {
		doc.MultiCell(width, 5, safe(line), "", "L", false)
	}
	doc.Ln(3)

	exec := Summarize(r)
	pdfHeading(doc, safe, width, "Executive summary")
	doc.SetFont("Helvetica", "B", 14)
	doc.SetTextColor(2, 12, 39)
	doc.MultiCell(width, 7, safe(fmt.Sprintf("Score: %d/100  (grade %s)", r.Score, r.Grade)), "", "L", false)
	doc.SetFont("Helvetica", "", 10)
	doc.SetTextColor(28, 34, 48)
	doc.MultiCell(width, 5, safe(fmt.Sprintf("Critical %d   High %d   Medium %d   Low %d   Info %d",
		r.Counts["critical"], r.Counts["high"], r.Counts["medium"], r.Counts["low"], r.Counts["info"])), "", "L", false)
	doc.Ln(1)
	doc.SetFont("Helvetica", "B", 11)
	doc.MultiCell(width, 5.5, safe(exec.Verdict), "", "L", false)
	doc.SetFont("Helvetica", "", 10)
	doc.MultiCell(width, 5, safe(exec.Overview), "", "L", false)
	if len(exec.Top) > 0 {
		doc.Ln(1)
		doc.SetFont("Helvetica", "B", 10)
		doc.MultiCell(width, 5, safe("Top risks in plain English"), "", "L", false)
		doc.SetFont("Helvetica", "", 10)
		for i, t := range exec.Top {
			doc.MultiCell(width, 5, safe(fmt.Sprintf("%d. %s (%d finding(s), worst: %s)", i+1, t.Title, t.Count, t.Severity.String())), "", "L", false)
			doc.SetTextColor(88, 98, 116)
			doc.MultiCell(width, 5, safe(t.Why), "", "L", false)
			doc.SetTextColor(28, 34, 48)
		}
		doc.Ln(1)
		doc.SetFont("Helvetica", "B", 10)
		doc.MultiCell(width, 5, safe("What to do first"), "", "L", false)
		doc.SetFont("Helvetica", "", 10)
		for i, a := range exec.Actions {
			doc.MultiCell(width, 5, safe(fmt.Sprintf("%d. %s", i+1, a)), "", "L", false)
		}
	}
	doc.Ln(1)
	doc.MultiCell(width, 5, safe(exec.Closing), "", "L", false)

	if rows := ConnectionRows(r); len(rows) > 0 {
		doc.Ln(3)
		pdfHeading(doc, safe, width, "Connection map")
		doc.SetFont("Helvetica", "", 9)
		fw := "unknown"
		if r.Network != nil && r.Network.ConnectionMap != nil && r.Network.ConnectionMap.Firewall.Status != "" {
			fw = r.Network.ConnectionMap.Firewall.Status
		}
		doc.MultiCell(width, 4.5, safe("Firewall: "+fw+". Local programs, listening ports, and peers. Green = localhost only, amber = LAN or Tailnet, red = all interfaces or internet."), "", "L", false)
		doc.Ln(1)
		doc.SetFont("Helvetica", "B", 8)
		cols := []float64{32, 36, 70, 28, 12}
		headers := []string{"From", "To", "Connection", "Exposure", "N"}
		for i, h := range headers {
			doc.CellFormat(cols[i], 5, safe(h), "B", 0, "L", false, 0, "")
		}
		doc.Ln(5)
		doc.SetFont("Helvetica", "", 8)
		for _, row := range rows {
			for i, cell := range row {
				if i >= len(cols) {
					break
				}
				doc.CellFormat(cols[i], 4.5, safe(truncatePDF(cell, int(cols[i]*1.6))), "", 0, "L", false, 0, "")
			}
			doc.Ln(4.5)
		}
	}

	if d := r.BaselineDiff; d != nil {
		doc.Ln(3)
		pdfHeading(doc, safe, width, "Changes since baseline")
		doc.SetFont("Helvetica", "", 10)
		doc.MultiCell(width, 5, safe(SummaryLine(d)), "", "L", false)
		doc.MultiCell(width, 5, safe(fmt.Sprintf("Compared with %s from %s (snuglai-scan v%s).", d.BaselineFile, d.BaselineDate, d.BaselineVersion)), "", "L", false)
		for _, it := range d.New {
			doc.MultiCell(width, 5, safe(fmt.Sprintf("NEW  %s [%s] %s%s", it.ID, strings.ToUpper(it.Severity), it.Title, atPath(it.Path))), "", "L", false)
		}
		for _, it := range d.Fixed {
			doc.MultiCell(width, 5, safe(fmt.Sprintf("FIXED  [%s] %s%s", strings.ToUpper(it.Severity), it.Title, atPath(it.Path))), "", "L", false)
		}
	}

	var cards, info []model.Finding
	for _, f := range r.Findings {
		if f.Severity >= model.Low {
			cards = append(cards, f)
		} else {
			info = append(info, f)
		}
	}

	if len(cards) > 0 {
		doc.Ln(3)
		pdfHeading(doc, safe, width, fmt.Sprintf("Findings in detail (%d)", len(cards)))
		for _, f := range cards {
			pdfFinding(doc, safe, width, f)
		}
	} else {
		doc.Ln(3)
		pdfHeading(doc, safe, width, "Findings in detail")
		doc.SetFont("Helvetica", "", 10)
		doc.MultiCell(width, 5, safe("No Low-or-higher findings in the checks snuglai-scan ran."), "", "L", false)
	}

	if len(info) > 0 {
		doc.Ln(3)
		pdfHeading(doc, safe, width, fmt.Sprintf("For your records: informational items (%d)", len(info)))
		doc.SetFont("Helvetica", "", 9)
		for _, f := range info {
			line := f.ID + "  " + f.Title
			if f.Path != "" {
				line += "  at " + f.Path
			}
			doc.MultiCell(width, 4.5, safe(line), "", "L", false)
			for _, ev := range f.Evidence {
				doc.SetTextColor(88, 98, 116)
				doc.MultiCell(width, 4.5, safe("    "+ev), "", "L", false)
				doc.SetTextColor(28, 34, 48)
			}
		}
	}

	doc.Ln(4)
	doc.SetFont("Helvetica", "", 9)
	doc.SetTextColor(88, 98, 116)
	doc.MultiCell(width, 4.5, safe(contactLine(r)), "", "L", false)
	doc.MultiCell(width, 4.5, safe("Confidential: contains file paths and host names. Share only with the owner of this computer."), "", "L", false)
	doc.MultiCell(width, 4.5, safe("Secret values are never printed or stored: only type, location and a hash fingerprint."), "", "L", false)

	if err := doc.Error(); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := doc.Output(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func truncatePDF(s string, n int) string {
	r := []rune(s)
	if n < 4 || len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func pdfHeading(doc *fpdf.Fpdf, safe func(string) string, width float64, title string) {
	doc.SetFont("Helvetica", "B", 13)
	doc.SetTextColor(2, 12, 39)
	doc.MultiCell(width, 7, safe(title), "", "L", false)
	doc.SetDrawColor(225, 230, 238)
	y := doc.GetY()
	doc.Line(pdfLeft, y, pdfLeft+width, y)
	doc.Ln(2)
	doc.SetTextColor(28, 34, 48)
}

func pdfFinding(doc *fpdf.Fpdf, safe func(string) string, width float64, f model.Finding) {
	doc.Ln(2)
	doc.SetFont("Helvetica", "B", 11)
	switch f.Severity {
	case model.Critical:
		doc.SetTextColor(165, 0, 42)
	case model.High:
		doc.SetTextColor(208, 50, 38)
	case model.Medium:
		doc.SetTextColor(160, 110, 0)
	default:
		doc.SetTextColor(27, 138, 168)
	}
	doc.MultiCell(width, 5.5, safe(fmt.Sprintf("%s  [%s]  %s", f.ID, strings.ToUpper(f.Severity.String()), f.Title)), "", "L", false)
	doc.SetTextColor(28, 34, 48)
	doc.SetFont("Helvetica", "", 10)
	if f.Path != "" {
		loc := f.Path
		if len(f.Lines) > 0 {
			var parts []string
			for _, n := range f.Lines {
				parts = append(parts, fmt.Sprint(n))
			}
			loc += "  line " + strings.Join(parts, ", ")
		}
		pdfLabel(doc, safe, width, "Where", loc)
	}
	if len(f.Evidence) > 0 {
		doc.SetFont("Helvetica", "B", 9)
		doc.SetTextColor(88, 98, 116)
		doc.MultiCell(width, 4.5, safe("Evidence (secret values are never shown)"), "", "L", false)
		doc.SetFont("Helvetica", "", 10)
		doc.SetTextColor(28, 34, 48)
		for _, ev := range f.Evidence {
			doc.MultiCell(width, 5, safe("- "+ev), "", "L", false)
		}
	}
	pdfLabel(doc, safe, width, "Why it matters", f.Impact)
	pdfLabel(doc, safe, width, "How to fix", f.Fix)
	if len(f.Remediation) > 0 {
		doc.SetFont("Helvetica", "", 10)
		for i, step := range f.Remediation {
			doc.MultiCell(width, 5, safe(fmt.Sprintf("%d. %s", i+1, step)), "", "L", false)
		}
	}
	if f.Explanation != "" {
		doc.Ln(1)
		doc.SetFont("Helvetica", "B", 9)
		doc.SetTextColor(88, 98, 116)
		doc.MultiCell(width, 4.5, safe("In plain English"), "", "L", false)
		doc.SetFont("Helvetica", "", 10)
		doc.SetTextColor(28, 34, 48)
		doc.MultiCell(width, 5, safe(f.Explanation), "", "L", false)
		modelName := f.ExplanationModel
		if modelName == "" {
			modelName = "local model"
		}
		doc.SetFont("Helvetica", "I", 8)
		doc.SetTextColor(88, 98, 116)
		doc.MultiCell(width, 4, safe("AI-written by a local model ("+modelName+"). This text may be imperfect. The finding, severity, and fix steps above come from the scanner rules."), "", "L", false)
		doc.SetTextColor(28, 34, 48)
	}
	if len(f.Refs) > 0 {
		pdfLabel(doc, safe, width, "References", strings.Join(f.Refs, ", "))
	}
}

func pdfLabel(doc *fpdf.Fpdf, safe func(string) string, width float64, label, body string) {
	if strings.TrimSpace(body) == "" {
		return
	}
	doc.SetFont("Helvetica", "B", 9)
	doc.SetTextColor(88, 98, 116)
	doc.MultiCell(width, 4.5, safe(label), "", "L", false)
	doc.SetFont("Helvetica", "", 10)
	doc.SetTextColor(28, 34, 48)
	doc.MultiCell(width, 5, safe(body), "", "L", false)
}
