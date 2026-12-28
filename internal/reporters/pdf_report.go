package reporters

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/go-pdf/fpdf"

	"caly/internal/core"
)

type rgbColor struct {
	r, g, b int
}

var (
	colNavy       = rgbColor{13, 26, 20}
	colAccent     = rgbColor{29, 122, 84}
	colText       = rgbColor{30, 41, 59}    // #1E293B
	colMuted      = rgbColor{100, 116, 139} // #64748B
	colBorder     = rgbColor{226, 232, 240} // #E2E8F0
	colSurface    = rgbColor{246, 248, 247}
	colRemBg      = rgbColor{236, 253, 245} // #ECFDF5
	colRemText    = rgbColor{6, 95, 70}     // #065F46
	colWhite      = rgbColor{255, 255, 255}
	colSevCrit    = rgbColor{143, 15, 47}
	colSevHigh    = rgbColor{196, 38, 79}
	colSevMedium  = rgbColor{153, 95, 0}
	colSevLow     = rgbColor{31, 111, 116}
	colSevInfo    = rgbColor{100, 116, 139}
	colStatusOK   = rgbColor{21, 128, 61}
	colStatusSkip = rgbColor{180, 83, 9}
)

func sevColor(sev core.Severity) rgbColor {
	switch sev {
	case core.SeverityCritical:
		return colSevCrit
	case core.SeverityHigh:
		return colSevHigh
	case core.SeverityMedium:
		return colSevMedium
	case core.SeverityLow:
		return colSevLow
	default:
		return colSevInfo
	}
}

func gradeColor(score int) rgbColor {
	switch {
	case score >= 85:
		return colStatusOK
	case score >= 65:
		return colSevMedium
	case score >= 45:
		return colSevHigh
	default:
		return colSevCrit
	}
}

func cleanPDFText(tr func(string) string, s string) string {
	r := strings.NewReplacer(
		"\u2014", "-",
		"\u2013", "-",
		"\u2018", "'",
		"\u2019", "'",
		"\u201c", `"`,
		"\u201d", `"`,
		"\u2192", "->",
		"\u2026", "...",
		"\r\n", "\n",
		"\r", "\n",
	)
	return tr(r.Replace(s))
}

func setFill(pdf *fpdf.Fpdf, c rgbColor) { pdf.SetFillColor(c.r, c.g, c.b) }
func setText(pdf *fpdf.Fpdf, c rgbColor) { pdf.SetTextColor(c.r, c.g, c.b) }
func setDraw(pdf *fpdf.Fpdf, c rgbColor) { pdf.SetDrawColor(c.r, c.g, c.b) }

func WritePDF(report *core.AuditReport, outputPath string) error {
	if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
		return err
	}

	pdf := fpdf.New("P", "mm", "A4", "")
	tr := pdf.UnicodeTranslatorFromDescriptor("")
	txt := func(s string) string { return cleanPDFText(tr, s) }

	const (
		marginL = 15.0
		marginR = 15.0
		marginT = 16.0
		pageW   = 210.0
		pageH   = 297.0
		bodyW   = pageW - marginL - marginR
		maxY    = 276.0
	)

	pdf.SetTitle("caly Security Posture Report", true)
	pdf.SetAuthor("caly "+core.Version, true)
	pdf.SetCreator("caly "+core.Version, true)
	pdf.SetMargins(marginL, marginT, marginR)
	pdf.SetAutoPageBreak(true, 18)
	pdf.AliasNbPages("{nb}")

	primaryTarget := "Multi-target Audit"
	if len(report.Targets) == 1 {
		primaryTarget = report.Targets[0]
	} else if len(report.Targets) > 1 {
		primaryTarget = fmt.Sprintf("%s (+%d more)", report.Targets[0], len(report.Targets)-1)
	}

	// subtle running header on pages 2+
	pdf.SetHeaderFunc(func() {
		if pdf.PageNo() == 1 {
			return
		}
		setText(pdf, colMuted)
		pdf.SetFont("Helvetica", "B", 8)
		pdf.SetXY(marginL, 8)
		pdf.CellFormat(bodyW/2, 5, txt("CALY  |  SECURITY POSTURE REPORT"), "", 0, "L", false, 0, "")
		pdf.SetFont("Helvetica", "", 8)
		pdf.CellFormat(bodyW/2, 5, txt(primaryTarget), "", 0, "R", false, 0, "")
		setDraw(pdf, colBorder)
		pdf.SetLineWidth(0.25)
		pdf.Line(marginL, 13.5, pageW-marginR, 13.5)
		pdf.SetY(marginT)
	})

	// running footer on every page
	pdf.SetFooterFunc(func() {
		pdf.SetY(-13)
		setDraw(pdf, colBorder)
		pdf.SetLineWidth(0.25)
		pdf.Line(marginL, pageH-14, pageW-marginR, pageH-14)
		setText(pdf, colMuted)
		pdf.SetFont("Helvetica", "", 8)
		pdf.CellFormat(bodyW/2, 6, txt("Generated locally by caly v"+core.Version), "", 0, "L", false, 0, "")
		pdf.CellFormat(bodyW/2, 6, txt(fmt.Sprintf("Page %d / {nb}", pdf.PageNo())), "", 0, "R", false, 0, "")
	})

	pdf.AddPage()

	// top executive cover banner
	bannerH := 42.0
	setFill(pdf, colNavy)
	pdf.Rect(0, 0, pageW, bannerH, "F")
	setFill(pdf, colAccent)
	pdf.Rect(0, bannerH, pageW, 1.8, "F")

	drawPDFLogo(pdf, marginL-2, 9, 24)
	setText(pdf, rgbColor{127, 214, 166})
	pdf.SetFont("Helvetica", "B", 8.5)
	pdf.SetXY(marginL+25, 9)
	pdf.CellFormat(125, 4, txt("SECURITY AUDIT REPORT"), "", 1, "L", false, 0, "")

	setText(pdf, colWhite)
	pdf.SetFont("Helvetica", "B", 20)
	pdf.SetXY(marginL+25, 14)
	pdf.CellFormat(100, 9, txt("caly"), "", 1, "L", false, 0, "")

	dateLabel := report.StartedAt
	if parsed, err := time.Parse(time.RFC3339, report.StartedAt); err == nil {
		dateLabel = parsed.Local().Format("2006-01-02 15:04 MST")
	}
	setText(pdf, rgbColor{203, 213, 225})
	pdf.SetFont("Helvetica", "", 9.5)
	pdf.SetXY(marginL+25, 25)
	pdf.CellFormat(110, 5, txt("Scope: "+primaryTarget), "", 1, "L", false, 0, "")
	pdf.SetXY(marginL+25, 31)
	pdf.CellFormat(110, 5, txt(fmt.Sprintf("Date: %s   |   Targets: %d   |   Checks run: %d", dateLabel, len(report.Targets), len(report.Results))), "", 1, "L", false, 0, "")

	// grade card on top right of banner
	score, grade := report.Score()
	gCol := gradeColor(score)
	cardX, cardY, cardW, cardH := pageW-marginR-36, 7.5, 36.0, 27.0
	setFill(pdf, rgbColor{8, 13, 11})
	setDraw(pdf, gCol)
	pdf.SetLineWidth(0.6)
	pdf.RoundedRect(cardX, cardY, cardW, cardH, 2.5, "1234", "FD")

	setText(pdf, rgbColor{148, 163, 184})
	pdf.SetFont("Helvetica", "B", 7)
	pdf.SetXY(cardX, cardY+2.5)
	pdf.CellFormat(cardW, 4, txt("POSTURE GRADE"), "", 0, "C", false, 0, "")

	setText(pdf, gCol)
	pdf.SetFont("Helvetica", "B", 18)
	pdf.SetXY(cardX, cardY+8)
	pdf.CellFormat(cardW, 9, txt(grade), "", 0, "C", false, 0, "")

	setText(pdf, colWhite)
	pdf.SetFont("Helvetica", "", 8.5)
	pdf.SetXY(cardX, cardY+19)
	pdf.CellFormat(cardW, 5, txt(fmt.Sprintf("%d / 100", score)), "", 0, "C", false, 0, "")

	// section 1: executive summary kpi cards
	pdf.SetY(bannerH + 9)
	drawPDFSectionTitle(pdf, txt, marginL, "Executive Summary")

	summary := report.ComputeSummary()
	sevList := []struct {
		sev   core.Severity
		label string
	}{
		{core.SeverityCritical, "CRITICAL"},
		{core.SeverityHigh, "HIGH"},
		{core.SeverityMedium, "MEDIUM"},
		{core.SeverityLow, "LOW"},
		{core.SeverityInfo, "INFO"},
	}

	kpiY := pdf.GetY()
	gap := 3.5
	kpiW := (bodyW - gap*4) / 5.0
	kpiH := 19.0
	totalFindings := 0

	for i, item := range sevList {
		count := summary[string(item.sev)]
		totalFindings += count
		x := marginL + float64(i)*(kpiW+gap)
		c := sevColor(item.sev)

		setFill(pdf, colSurface)
		setDraw(pdf, colBorder)
		pdf.SetLineWidth(0.25)
		pdf.RoundedRect(x, kpiY, kpiW, kpiH, 2.0, "1234", "FD")

		// top color accent bar
		setFill(pdf, c)
		pdf.Rect(x, kpiY, kpiW, 2.2, "F")

		setText(pdf, c)
		pdf.SetFont("Helvetica", "B", 15)
		pdf.SetXY(x, kpiY+4.5)
		pdf.CellFormat(kpiW, 7, fmt.Sprintf("%d", count), "", 0, "C", false, 0, "")

		setText(pdf, colMuted)
		pdf.SetFont("Helvetica", "B", 7)
		pdf.SetXY(x, kpiY+12.5)
		pdf.CellFormat(kpiW, 4, item.label, "", 0, "C", false, 0, "")
	}

	pdf.SetY(kpiY + kpiH + 4.5)

	// horizontal stacked severity distribution bar
	if totalFindings > 0 {
		barY := pdf.GetY()
		barH := 3.2
		curX := marginL
		for _, item := range sevList {
			count := summary[string(item.sev)]
			if count == 0 {
				continue
			}
			segW := bodyW * (float64(count) / float64(totalFindings))
			if segW < 1.2 {
				segW = 1.2
			}
			if curX+segW > marginL+bodyW {
				segW = marginL + bodyW - curX
			}
			setFill(pdf, sevColor(item.sev))
			pdf.Rect(curX, barY, segW, barH, "F")
			curX += segW
		}
		pdf.SetY(barY + barH + 6)
	} else {
		pdf.Ln(3)
	}

	// target overview table when auditing multiple targets
	if len(report.Targets) > 1 {
		drawPDFSectionTitle(pdf, txt, marginL, fmt.Sprintf("Target Breakdown (%d targets)", len(report.Targets)))
		sortedTargets := append([]string(nil), report.Targets...)
		sort.Strings(sortedTargets)

		cols := []float64{72, 22, 18, 18, 18, 16, 16}
		headers := []string{"Target", "Grade", "Crit", "High", "Med", "Low", "Info"}
		drawPDFTableHeader(pdf, txt, marginL, cols, headers)

		for idx, t := range sortedTargets {
			if pdf.GetY()+7 > maxY {
				pdf.AddPage()
				drawPDFTableHeader(pdf, txt, marginL, cols, headers)
			}
			sub := report.ForTarget(t)
			subSum := sub.ComputeSummary()
			subScore, subGrade := sub.Score()

			fill := idx%2 == 1
			if fill {
				setFill(pdf, colSurface)
			} else {
				setFill(pdf, colWhite)
			}
			setDraw(pdf, colBorder)
			pdf.SetLineWidth(0.2)
			setText(pdf, colText)
			pdf.SetFont("Helvetica", "", 8.5)
			pdf.SetX(marginL)
			pdf.CellFormat(cols[0], 6.5, txt(truncateRunes(t, 40)), "B", 0, "L", fill, 0, "")
			setText(pdf, gradeColor(subScore))
			pdf.SetFont("Helvetica", "B", 8.5)
			pdf.CellFormat(cols[1], 6.5, fmt.Sprintf("%s (%d)", subGrade, subScore), "B", 0, "C", fill, 0, "")
			setText(pdf, colText)
			pdf.SetFont("Helvetica", "", 8.5)
			pdf.CellFormat(cols[2], 6.5, fmt.Sprintf("%d", subSum["critical"]), "B", 0, "C", fill, 0, "")
			pdf.CellFormat(cols[3], 6.5, fmt.Sprintf("%d", subSum["high"]), "B", 0, "C", fill, 0, "")
			pdf.CellFormat(cols[4], 6.5, fmt.Sprintf("%d", subSum["medium"]), "B", 0, "C", fill, 0, "")
			pdf.CellFormat(cols[5], 6.5, fmt.Sprintf("%d", subSum["low"]), "B", 0, "C", fill, 0, "")
			pdf.CellFormat(cols[6], 6.5, fmt.Sprintf("%d", subSum["info"]), "B", 1, "C", fill, 0, "")
		}
		pdf.Ln(6)
	}

	// section 2: detailed findings as clean structured cards
	findings := report.AllFindings()
	if pdf.GetY() > maxY-30 {
		pdf.AddPage()
	}
	drawPDFSectionTitle(pdf, txt, marginL, fmt.Sprintf("Detailed Findings (%d)", len(findings)))

	if len(findings) == 0 {
		setFill(pdf, colRemBg)
		setDraw(pdf, rgbColor{167, 243, 208})
		pdf.RoundedRect(marginL, pdf.GetY(), bodyW, 12, 2, "1234", "FD")
		setText(pdf, colRemText)
		pdf.SetFont("Helvetica", "B", 9.5)
		pdf.SetXY(marginL+4, pdf.GetY()+3.5)
		pdf.CellFormat(bodyW-8, 5, txt("No security findings reported across the audited scope."), "", 1, "L", false, 0, "")
		pdf.Ln(6)
	} else {
		for _, f := range findings {
			drawFindingCard(pdf, txt, marginL, bodyW, maxY, f)
		}
	}

	// section 3: module execution log appendix
	if pdf.GetY() > maxY-35 {
		pdf.AddPage()
	}
	pdf.Ln(2)
	drawPDFSectionTitle(pdf, txt, marginL, fmt.Sprintf("Appendix: Module Execution Log (%d runs)", len(report.Results)))

	modCols := []float64{56, 34, 58, 16, 16}
	modHeaders := []string{"Target", "Module", "Status", "Found", "Time"}
	drawPDFTableHeader(pdf, txt, marginL, modCols, modHeaders)

	for idx, r := range report.Results {
		if pdf.GetY()+6.5 > maxY {
			pdf.AddPage()
			drawPDFTableHeader(pdf, txt, marginL, modCols, modHeaders)
		}
		fill := idx%2 == 1
		if fill {
			setFill(pdf, colSurface)
		} else {
			setFill(pdf, colWhite)
		}
		setDraw(pdf, colBorder)
		pdf.SetLineWidth(0.2)

		statusLabel := "OK"
		statusCol := colStatusOK
		switch r.Status {
		case "error":
			statusLabel = "ERROR: " + truncateRunes(r.Error, 34)
			statusCol = colSevHigh
		case "skipped":
			statusLabel = "SKIPPED (" + truncateRunes(r.SkipReason, 28) + ")"
			statusCol = colStatusSkip
		}

		pdf.SetX(marginL)
		setText(pdf, colText)
		pdf.SetFont("Helvetica", "", 8)
		pdf.CellFormat(modCols[0], 6, txt(truncateRunes(r.Target, 34)), "B", 0, "L", fill, 0, "")
		pdf.SetFont("Courier", "", 8)
		pdf.CellFormat(modCols[1], 6, txt(r.Module), "B", 0, "L", fill, 0, "")
		setText(pdf, statusCol)
		pdf.SetFont("Helvetica", "B", 7.5)
		pdf.CellFormat(modCols[2], 6, txt(statusLabel), "B", 0, "L", fill, 0, "")
		setText(pdf, colText)
		pdf.SetFont("Helvetica", "", 8)
		pdf.CellFormat(modCols[3], 6, fmt.Sprintf("%d", len(r.Findings)), "B", 0, "C", fill, 0, "")
		pdf.CellFormat(modCols[4], 6, fmt.Sprintf("%dms", r.DurationMS), "B", 1, "R", fill, 0, "")
	}

	return pdf.OutputFileAndClose(outputPath)
}

func drawPDFSectionTitle(pdf *fpdf.Fpdf, txt func(string) string, x float64, title string) {
	y := pdf.GetY()
	setFill(pdf, colAccent)
	pdf.Rect(x, y+0.6, 2.2, 5.2, "F")
	setText(pdf, colNavy)
	pdf.SetFont("Helvetica", "B", 12)
	pdf.SetXY(x+4.5, y)
	pdf.CellFormat(170, 6.5, txt(title), "", 1, "L", false, 0, "")
	pdf.Ln(2)
}

func drawPDFTableHeader(pdf *fpdf.Fpdf, txt func(string) string, x float64, cols []float64, headers []string) {
	setFill(pdf, colNavy)
	setText(pdf, colWhite)
	pdf.SetFont("Helvetica", "B", 8)
	pdf.SetX(x)
	for i, h := range headers {
		align := "L"
		if i > 0 && len(headers) == 7 {
			align = "C"
		}
		if len(headers) == 5 && i == 3 {
			align = "C"
		}
		if len(headers) == 5 && i == 4 {
			align = "R"
		}
		ln := 0
		if i == len(headers)-1 {
			ln = 1
		}
		pdf.CellFormat(cols[i], 7, txt(strings.ToUpper(h)), "", ln, align, true, 0, "")
	}
}

func formatEvidenceInline(ev map[string]string) string {
	if len(ev) == 0 {
		return ""
	}
	keys := make([]string, 0, len(ev))
	for k, v := range ev {
		if strings.TrimSpace(v) != "" {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return ""
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%s", k, truncateRunes(ev[k], 110)))
	}
	return strings.Join(parts, "  |  ")
}

func drawFindingCard(pdf *fpdf.Fpdf, txt func(string) string, x, bodyW, maxY float64, f core.Finding) {
	innerW := bodyW - 9.0
	titleText := txt(f.Title)
	detailText := txt(f.Detail)
	evText := txt(formatEvidenceInline(f.Evidence))
	remText := txt(f.Remediation)

	// measure wrapped lines accurately before drawing so cards never split across pages
	pdf.SetFont("Helvetica", "B", 9.5)
	titleLines := len(pdf.SplitLines([]byte(titleText), innerW-48))
	if titleLines < 1 {
		titleLines = 1
	}

	pdf.SetFont("Helvetica", "", 8.5)
	detailLines := len(pdf.SplitLines([]byte(detailText), innerW))
	if detailLines < 1 {
		detailLines = 1
	}

	evLines := 0
	if evText != "" {
		pdf.SetFont("Courier", "", 7.5)
		evLines = len(pdf.SplitLines([]byte(evText), innerW-4))
	}

	remLines := 0
	if remText != "" {
		pdf.SetFont("Helvetica", "", 8)
		remLines = len(pdf.SplitLines([]byte("Remediation: "+remText), innerW-4))
	}

	cardH := 4.0 + float64(titleLines)*4.8 + 4.5 + float64(detailLines)*4.2 + 3.0
	if evLines > 0 {
		cardH += float64(evLines)*3.8 + 3.5
	}
	if remLines > 0 {
		cardH += float64(remLines)*4.0 + 4.5
	}

	if pdf.GetY()+cardH > maxY {
		pdf.AddPage()
	}

	startY := pdf.GetY()
	sCol := sevColor(f.Severity)

	// outer card box
	setFill(pdf, colWhite)
	setDraw(pdf, colBorder)
	pdf.SetLineWidth(0.25)
	pdf.RoundedRect(x, startY, bodyW, cardH, 2.0, "1234", "FD")

	// left severity stripe
	setFill(pdf, sCol)
	pdf.Rect(x, startY+0.6, 2.4, cardH-1.2, "F")

	curX := x + 5.5
	curY := startY + 3.2

	// severity badge pill
	badgeW := 18.0
	setFill(pdf, sCol)
	pdf.RoundedRect(curX, curY, badgeW, 4.6, 1.0, "1234", "F")
	setText(pdf, colWhite)
	pdf.SetFont("Helvetica", "B", 7)
	pdf.SetXY(curX, curY+0.4)
	pdf.CellFormat(badgeW, 3.8, strings.ToUpper(string(f.Severity)), "", 0, "C", false, 0, "")

	// rule id tag
	setText(pdf, colMuted)
	pdf.SetFont("Courier", "B", 8)
	pdf.SetXY(curX+badgeW+2.5, curY+0.4)
	pdf.CellFormat(24, 4, txt(f.RuleID), "", 0, "L", false, 0, "")

	// finding title
	setText(pdf, colNavy)
	pdf.SetFont("Helvetica", "B", 9.5)
	pdf.SetXY(curX+badgeW+27, curY)
	pdf.MultiCell(innerW-badgeW-27, 4.6, titleText, "", "L", false)

	// target + module metadata line
	curY = startY + 3.2 + float64(titleLines)*4.8 + 0.6
	setText(pdf, colMuted)
	pdf.SetFont("Helvetica", "", 7.8)
	pdf.SetXY(curX, curY)
	pdf.CellFormat(innerW, 4, txt(fmt.Sprintf("Target: %s   |   Module: %s", f.Target, f.Module)), "", 1, "L", false, 0, "")

	// detail body
	curY += 4.3
	setText(pdf, colText)
	pdf.SetFont("Helvetica", "", 8.5)
	pdf.SetXY(curX, curY)
	pdf.MultiCell(innerW, 4.2, detailText, "", "L", false)
	curY = pdf.GetY() + 1.2

	// optional evidence box
	if evLines > 0 {
		boxH := float64(evLines)*3.8 + 2.2
		setFill(pdf, colSurface)
		setDraw(pdf, colBorder)
		pdf.RoundedRect(curX, curY, innerW, boxH, 1.0, "1234", "FD")
		setText(pdf, colMuted)
		pdf.SetFont("Courier", "", 7.5)
		pdf.SetXY(curX+2, curY+1.1)
		pdf.MultiCell(innerW-4, 3.8, evText, "", "L", false)
		curY += boxH + 1.5
	}

	// optional remediation callout
	if remLines > 0 {
		boxH := float64(remLines)*4.0 + 2.6
		setFill(pdf, colRemBg)
		setDraw(pdf, rgbColor{167, 243, 208})
		pdf.RoundedRect(curX, curY, innerW, boxH, 1.0, "1234", "FD")
		setText(pdf, colRemText)
		pdf.SetFont("Helvetica", "", 8)
		pdf.SetXY(curX+2, curY+1.3)
		pdf.MultiCell(innerW-4, 4.0, "Remediation: "+remText, "", "L", false)
	}

	pdf.SetY(startY + cardH + 3.2)
}

// drawPDFLogo draws the caly mark (a bud between two sepals) in a size x size mm box.
func drawPDFLogo(pdf *fpdf.Fpdf, x, y, size float64) {
	k := size / 120
	px := func(v float64) float64 { return x + v*k }
	py := func(v float64) float64 { return y + v*k }
	curve := func(a, b, c, d, e, f float64) {
		pdf.CurveBezierCubicTo(px(a), py(b), px(c), py(d), px(e), py(f))
	}

	pdf.SetFillColor(255, 111, 145)
	pdf.MoveTo(px(60), py(22))
	curve(74, 38, 78, 52, 60, 70)
	curve(42, 52, 46, 38, 60, 22)
	pdf.ClosePath()
	pdf.DrawPath("F")

	pdf.SetDrawColor(127, 214, 166)
	pdf.SetLineWidth(6 * k)
	pdf.SetLineCapStyle("round")
	pdf.SetLineJoinStyle("round")
	pdf.MoveTo(px(60), py(100))
	curve(30, 98, 14, 74, 18, 40)
	curve(40, 48, 56, 70, 60, 100)
	curve(90, 98, 106, 74, 102, 40)
	curve(80, 48, 64, 70, 60, 100)
	pdf.LineTo(px(60), py(114))
	pdf.DrawPath("D")
	pdf.SetLineCapStyle("butt")
	pdf.SetLineJoinStyle("miter")
}
