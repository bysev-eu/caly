package reporters

import (
	"encoding/json"
	"os"
	"path/filepath"

	"caly/internal/core"
)

func sarifLevel(sev core.Severity) string {
	switch sev {
	case core.SeverityCritical, core.SeverityHigh:
		return "error"
	case core.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func WriteSARIF(report *core.AuditReport, outputPath string) error {
	rulesMap := make(map[string]map[string]any)
	rulesList := make([]map[string]any, 0)
	results := make([]map[string]any, 0)

	for _, f := range report.AllFindings() {
		if _, exists := rulesMap[f.RuleID]; !exists {
			help := f.Remediation
			if help == "" {
				help = f.Detail
			}
			rule := map[string]any{
				"id":               f.RuleID,
				"shortDescription": map[string]string{"text": f.Title},
				"help":             map[string]string{"text": help},
			}
			rulesMap[f.RuleID] = rule
			rulesList = append(rulesList, rule)
		}

		results = append(results, map[string]any{
			"ruleId":  f.RuleID,
			"level":   sarifLevel(f.Severity),
			"message": map[string]string{"text": f.Title + ": " + f.Detail},
			"locations": []map[string]any{
				{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]string{"uri": f.Target},
					},
				},
			},
			"properties": map[string]any{
				"module":   f.Module,
				"severity": string(f.Severity),
				"evidence": f.Evidence,
			},
		})
	}

	sarif := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":    "caly",
						"version": core.Version,
						"rules":   rulesList,
					},
				},
				"results": results,
			},
		},
	}

	if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(sarif, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(outputPath, data, 0o644)
}
