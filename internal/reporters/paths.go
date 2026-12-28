package reporters

import (
	"fmt"
	"path/filepath"
	"time"

	"caly/internal/core"
)

func FormatTimestamp(t time.Time) string {
	// windows-safe timestamp without colons
	return t.Format("2006-01-02_15-04-05")
}

func BuildReportDir(outDir string, target core.Target, ts string) string {
	return filepath.Join(outDir, fmt.Sprintf("%s,%s", target.Slug(), ts))
}

func ResolveOutputPath(runDir, requested string) string {
	// bare filenames go inside report/<domain>,<timestamp>/; explicit paths stay as given
	if filepath.Dir(requested) == "." {
		return filepath.Join(runDir, filepath.Base(requested))
	}
	return requested
}
