package reporters

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"caly/internal/core"
)

func RenderDiff(w io.Writer, diff *core.DiffReport, showUnchanged bool) {
	fmt.Fprintf(w, "%sReport Diff%s\n", ansiBold, ansiReset)
	if diff.OldPath != "" || diff.NewPath != "" {
		fmt.Fprintf(w, "Old: %s (%s)\n", diff.OldPath, diff.OldStartedAt)
		fmt.Fprintf(w, "New: %s (%s)\n\n", diff.NewPath, diff.NewStartedAt)
	}

	rows := make([][]string, 0)
	for _, f := range diff.New {
		rows = append(rows, []string{
			ansiRed + "+ NEW" + ansiReset,
			colorizeSeverity(f.Severity),
			f.RuleID,
			f.Target,
			f.Title,
			truncateRunes(f.Detail, 70),
		})
	}
	for _, f := range diff.Fixed {
		rows = append(rows, []string{
			ansiGreen + "- FIXED" + ansiReset,
			colorizeSeverity(f.Severity),
			f.RuleID,
			f.Target,
			f.Title,
			truncateRunes(f.Detail, 70),
		})
	}
	if showUnchanged {
		for _, f := range diff.Unchanged {
			rows = append(rows, []string{
				ansiDim + "= SAME" + ansiReset,
				colorizeSeverity(f.Severity),
				f.RuleID,
				f.Target,
				f.Title,
				truncateRunes(f.Detail, 70),
			})
		}
	}

	if len(rows) == 0 {
		fmt.Fprintln(w, ansiGreen+"No differences between reports."+ansiReset)
	} else {
		printAlignedTable(w, []string{"CHANGE", "SEVERITY", "RULE", "TARGET", "TITLE", "DETAIL"}, rows)
	}

	fmt.Fprintf(
		w,
		"\nDiff Summary -> new: %d, fixed: %d, unchanged: %d\n",
		diff.Summary["new"],
		diff.Summary["fixed"],
		diff.Summary["unchanged"],
	)
}

func WriteDiffJSON(diff *core.DiffReport, outputPath string) error {
	if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(diff, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(outputPath, data, 0o644)
}
