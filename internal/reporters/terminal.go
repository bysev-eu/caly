package reporters

import (
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"caly/internal/core"
)

const (
	ansiReset  = "\x1b[0m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
	ansiCyan   = "\x1b[36m"
	ansiDim    = "\x1b[2m"
	ansiBold   = "\x1b[1m"
)

var ansiEscapeRe = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func visibleLen(s string) int {
	return utf8.RuneCountInString(ansiEscapeRe.ReplaceAllString(s, ""))
}

func truncateRunes(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max-3]) + "..."
}

func printAlignedTable(w io.Writer, headers []string, rows [][]string) {
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = visibleLen(h)
	}
	for _, row := range rows {
		for i, cell := range row {
			if i < len(widths) {
				if n := visibleLen(cell); n > widths[i] {
					widths[i] = n
				}
			}
		}
	}

	writeRow := func(cols []string) {
		for i, col := range cols {
			if i == len(cols)-1 {
				fmt.Fprint(w, col)
			} else {
				pad := widths[i] - visibleLen(col) + 2
				if pad < 2 {
					pad = 2
				}
				fmt.Fprint(w, col+strings.Repeat(" ", pad))
			}
		}
		fmt.Fprintln(w)
	}

	writeRow(headers)
	for _, row := range rows {
		writeRow(row)
	}
}

func colorizeSeverity(sev core.Severity) string {
	label := strings.ToUpper(string(sev))
	switch sev {
	case core.SeverityCritical:
		return ansiBold + ansiRed + label + ansiReset
	case core.SeverityHigh:
		return ansiRed + label + ansiReset
	case core.SeverityMedium:
		return ansiYellow + label + ansiReset
	case core.SeverityLow:
		return ansiCyan + label + ansiReset
	default:
		return ansiDim + label + ansiReset
	}
}

func RenderTerminal(w io.Writer, report *core.AuditReport) {
	fmt.Fprintln(w, ansiBold+"Module Runs"+ansiReset)
	modRows := make([][]string, 0, len(report.Results))
	for _, res := range report.Results {
		status := ansiGreen + "ok" + ansiReset
		switch res.Status {
		case "error":
			status = ansiRed + "error: " + res.Error + ansiReset
		case "skipped":
			reason := ""
			if res.SkipReason != "" {
				reason = " (" + res.SkipReason + ")"
			}
			status = ansiYellow + "skipped" + reason + ansiReset
		}
		modRows = append(modRows, []string{
			res.Target,
			res.Module,
			status,
			fmt.Sprintf("%d", len(res.Findings)),
			fmt.Sprintf("%dms", res.DurationMS),
		})
	}
	printAlignedTable(w, []string{"TARGET", "MODULE", "STATUS", "FINDINGS", "TIME"}, modRows)
	fmt.Fprintln(w)

	findings := report.AllFindings()
	if len(findings) == 0 {
		fmt.Fprintln(w, ansiGreen+"No findings reported."+ansiReset)
		return
	}

	fmt.Fprintln(w, ansiBold+"Findings"+ansiReset)
	findingRows := make([][]string, 0, len(findings))
	for _, f := range findings {
		findingRows = append(findingRows, []string{
			colorizeSeverity(f.Severity),
			f.RuleID,
			f.Target,
			f.Title,
			truncateRunes(f.Detail, 90),
		})
	}
	printAlignedTable(w, []string{"SEVERITY", "RULE", "TARGET", "TITLE", "DETAIL"}, findingRows)

	summary := report.ComputeSummary()
	order := []core.Severity{core.SeverityCritical, core.SeverityHigh, core.SeverityMedium, core.SeverityLow, core.SeverityInfo}
	parts := make([]string, 0)
	for _, sev := range order {
		if c := summary[string(sev)]; c > 0 {
			parts = append(parts, fmt.Sprintf("%s: %d", sev, c))
		}
	}
	if len(parts) == 0 {
		fmt.Fprintln(w, "\nSummary -> clean")
	} else {
		fmt.Fprintf(w, "\nSummary -> %s\n", strings.Join(parts, ", "))
	}
}
