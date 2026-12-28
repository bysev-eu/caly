package reporters

import (
	"encoding/json"
	"os"
	"path/filepath"

	"caly/internal/core"
)

func WriteJSON(report *core.AuditReport, outputPath string) error {
	report.ComputeSummary()
	if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(outputPath, data, 0o644)
}
