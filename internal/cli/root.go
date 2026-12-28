package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"caly/internal/core"
	"caly/internal/modules"
	"caly/internal/reporters"
	"caly/internal/viewer"
)

type exitError struct {
	code int
	msg  string
}

func (e exitError) Error() string { return e.msg }

func Execute() int {
	rootCmd := &cobra.Command{
		Use:           "caly",
		Short:         "Modular local security posture auditor",
		Version:       core.Version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	rootCmd.AddCommand(newListCmd(), newRunCmd(), newRunConfigCmd(), newDiffCmd(), newViewCmd())

	if err := rootCmd.Execute(); err != nil {
		var ee exitError
		if errors.As(err, &ee) {
			if ee.msg != "" {
				fmt.Fprintln(os.Stderr, ee.msg)
			}
			return ee.code
		}
		fmt.Fprintln(os.Stderr, "Error:", err)
		return 1
	}
	return 0
}

func runWithProgress(
	ctx context.Context,
	runner *core.Runner,
	targets []core.Target,
	modNames []string,
	profile string,
	expandSubs bool,
	noProgress bool,
) ([]core.Target, *core.AuditReport, error) {
	if expandSubs {
		before := len(targets)
		expandProgress := reporters.NewLiveProgress(os.Stderr, !noProgress)
		runner.OnProgress = expandProgress.HandleEvent
		expandProgress.Start()
		targets = runner.ExpandTargets(ctx, targets, &modules.SubdomainsModule{})
		expandProgress.Stop()
		if added := len(targets) - before; added > 0 {
			fmt.Printf("Expanded %d subdomain(s) into audit queue.\n\n", added)
		}
	}

	runProgress := reporters.NewLiveProgress(os.Stderr, !noProgress)
	runner.OnProgress = runProgress.HandleEvent
	runProgress.Start()
	report, err := runner.Run(ctx, targets, modNames, profile)
	runProgress.Stop()
	runner.OnProgress = nil

	return targets, report, err
}

func newListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List all available audit modules",
		Run: func(cmd *cobra.Command, args []string) {
			reg := modules.BuildDefaultRegistry()
			tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "NAME\tTARGETS\tPROFILES\tDESCRIPTION")
			for _, m := range reg.All() {
				kinds := make([]string, 0, len(m.SupportedTargets()))
				for _, k := range m.SupportedTargets() {
					kinds = append(kinds, string(k))
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n",
					m.Name(),
					strings.Join(kinds, ", "),
					strings.Join(m.Profiles(), ", "),
					m.Description(),
				)
			}
			_ = tw.Flush()
		},
	}
}

func newRunCmd() *cobra.Command {
	var (
		modNames      []string
		runAll        bool
		profile       string
		scopeFile     string
		ignoreFile    string
		outDir        string
		noSave        bool
		noProgress    bool
		expandSubs    bool
		splitReports  bool
		strictHTTPTLS bool
		jsonOut       string
		htmlOut       string
		pdfOut        string
		sarifOut      string
		failOn        string
		timeoutSec    float64
		concurrency   int
		maxPerHost    int
	)

	cmd := &cobra.Command{
		Use:   "run [target...]",
		Short: "Run security checks on one or more URLs, domains, or local repos",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(modNames) == 0 && profile == "" && !runAll {
				return exitError{code: 2, msg: "Specify --all, --profile, or at least one --module."}
			}

			targets := make([]core.Target, 0, len(args))
			for _, raw := range args {
				t, err := core.ParseTarget(raw)
				if err != nil {
					return err
				}
				targets = append(targets, t)
			}

			var scope core.ScopePolicy
			if scopeFile != "" {
				var err error
				scope, err = core.LoadScopeFile(scopeFile)
				if err != nil {
					return err
				}
			}
			baseline, err := core.LoadBaselineFile(ignoreFile)
			if err != nil {
				return err
			}

			reg := modules.BuildDefaultRegistry()
			runner := core.NewRunner(reg)
			runner.Scope = scope
			runner.Baseline = baseline
			runner.Concurrency = concurrency
			runner.MaxPerHost = maxPerHost
			runner.StrictHTTPTLS = strictHTTPTLS
			runner.Timeout = time.Duration(timeoutSec * float64(time.Second))

			selectedProfile := profile
			if runAll {
				selectedProfile = ""
			}

			var report *core.AuditReport
			targets, report, err = runWithProgress(
				context.Background(),
				runner,
				targets,
				modNames,
				selectedProfile,
				expandSubs,
				noProgress,
			)
			if err != nil {
				return err
			}

			reporters.RenderTerminal(os.Stdout, report)

			if !noSave {
				consolidate := expandSubs && !splitReports
				if err := saveReports(report, targets, outDir, jsonOut, htmlOut, pdfOut, sarifOut, consolidate); err != nil {
					return err
				}
			}

			if failOn != "" {
				threshold, err := core.ParseSeverity(failOn)
				if err != nil {
					return err
				}
				if report.HasSeverityAtLeast(threshold) {
					return exitError{code: 1}
				}
			}
			return nil
		},
	}

	cmd.Flags().StringSliceVarP(&modNames, "module", "m", nil, "Run specific module(s)")
	cmd.Flags().BoolVar(&runAll, "all", false, "Run all modules compatible with the target")
	cmd.Flags().StringVarP(&profile, "profile", "p", "", "Filter modules by profile (quick, passive, web, dns, infra, recon, code, ci, full)")
	cmd.Flags().StringVar(&scopeFile, "scope", "", "YAML file containing allowed_domains / allowed_paths")
	cmd.Flags().StringVar(&ignoreFile, "ignore", "", "YAML baseline file to suppress accepted findings")
	cmd.Flags().StringVar(&outDir, "out-dir", "report", "Base folder for saved reports (report/<domain>,<timestamp>/)")
	cmd.Flags().BoolVar(&noSave, "no-save", false, "Print to terminal only without writing report files")
	cmd.Flags().BoolVar(&noProgress, "no-progress", false, "Disable live current-task progress line")
	cmd.Flags().BoolVar(&expandSubs, "expand-subdomains", false, "Discover passive subdomains first and audit them automatically")
	cmd.Flags().BoolVar(&splitReports, "split-reports", false, "Save one report folder per subdomain instead of grouping by apex domain")
	cmd.Flags().BoolVar(&strictHTTPTLS, "strict-http-tls", false, "Abort HTTP modules on expired/self-signed certs (tls_check always verifies strictly)")
	cmd.Flags().StringVar(&jsonOut, "json", "", "JSON filename or explicit path")
	cmd.Flags().StringVar(&htmlOut, "html", "", "HTML filename or explicit path")
	cmd.Flags().StringVar(&pdfOut, "pdf", "", "PDF filename or explicit path")
	cmd.Flags().StringVar(&sarifOut, "sarif", "", "SARIF filename or explicit path")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "Exit with code 1 if any finding meets/exceeds severity (low, medium, high, critical)")
	cmd.Flags().Float64Var(&timeoutSec, "timeout", 12.0, "Per-module timeout in seconds")
	cmd.Flags().IntVar(&concurrency, "concurrency", 6, "Max parallel modules overall")
	cmd.Flags().IntVar(&maxPerHost, "max-per-host", 2, "Max concurrent network modules targeting the same IP")

	return cmd
}

type projectConfig struct {
	Scope    core.ScopePolicy `yaml:"scope"`
	Settings struct {
		Timeout          float64 `yaml:"timeout"`
		Concurrency      int     `yaml:"concurrency"`
		MaxPerHost       int     `yaml:"max_per_host"`
		Profile          string  `yaml:"profile"`
		ExpandSubdomains bool    `yaml:"expand_subdomains"`
		SplitReports     bool    `yaml:"split_reports"`
		StrictHTTPTLS    bool    `yaml:"strict_http_tls"`
		FailOn           string  `yaml:"fail_on"`
	} `yaml:"settings"`
	Targets []string `yaml:"targets"`
	Reports struct {
		OutDir  string   `yaml:"out_dir"`
		Formats []string `yaml:"formats"`
		JSON    string   `yaml:"json"`
		HTML    string   `yaml:"html"`
		PDF     string   `yaml:"pdf"`
		SARIF   string   `yaml:"sarif"`
	} `yaml:"reports"`
}

func newRunConfigCmd() *cobra.Command {
	var (
		ignoreFile string
		noSave     bool
		noProgress bool
	)

	cmd := &cobra.Command{
		Use:   "run-config <config.yaml>",
		Short: "Run a multi-target audit defined in a YAML project config",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			data, err := os.ReadFile(args[0])
			if err != nil {
				return err
			}
			var cfg projectConfig
			if err := yaml.Unmarshal(data, &cfg); err != nil {
				return err
			}
			if len(cfg.Targets) == 0 {
				return exitError{code: 2, msg: "No targets defined in config file."}
			}

			targets := make([]core.Target, 0, len(cfg.Targets))
			for _, raw := range cfg.Targets {
				t, err := core.ParseTarget(raw)
				if err != nil {
					return err
				}
				targets = append(targets, t)
			}

			baseline, err := core.LoadBaselineFile(ignoreFile)
			if err != nil {
				return err
			}

			reg := modules.BuildDefaultRegistry()
			runner := core.NewRunner(reg)
			runner.Scope = cfg.Scope
			runner.Baseline = baseline
			runner.StrictHTTPTLS = cfg.Settings.StrictHTTPTLS
			if cfg.Settings.Concurrency > 0 {
				runner.Concurrency = cfg.Settings.Concurrency
			}
			if cfg.Settings.MaxPerHost > 0 {
				runner.MaxPerHost = cfg.Settings.MaxPerHost
			}
			if cfg.Settings.Timeout > 0 {
				runner.Timeout = time.Duration(cfg.Settings.Timeout * float64(time.Second))
			}

			profile := cfg.Settings.Profile
			if profile == "" {
				profile = "full"
			}

			var report *core.AuditReport
			targets, report, err = runWithProgress(
				context.Background(),
				runner,
				targets,
				nil,
				profile,
				cfg.Settings.ExpandSubdomains,
				noProgress,
			)
			if err != nil {
				return err
			}

			reporters.RenderTerminal(os.Stdout, report)

			if !noSave {
				outDir := cfg.Reports.OutDir
				if outDir == "" {
					outDir = "report"
				}
				fmtSet := make(map[string]bool)
				for _, f := range cfg.Reports.Formats {
					fmtSet[strings.ToLower(f)] = true
				}
				if len(fmtSet) == 0 && cfg.Reports.JSON == "" && cfg.Reports.HTML == "" && cfg.Reports.PDF == "" && cfg.Reports.SARIF == "" {
					fmtSet["json"] = true
					fmtSet["html"] = true
					fmtSet["pdf"] = true
					fmtSet["sarif"] = true
				}
				jsonOut := cfg.Reports.JSON
				if jsonOut == "" && fmtSet["json"] {
					jsonOut = "report.json"
				}
				htmlOut := cfg.Reports.HTML
				if htmlOut == "" && fmtSet["html"] {
					htmlOut = "report.html"
				}
				pdfOut := cfg.Reports.PDF
				if pdfOut == "" && fmtSet["pdf"] {
					pdfOut = "report.pdf"
				}
				sarifOut := cfg.Reports.SARIF
				if sarifOut == "" && fmtSet["sarif"] {
					sarifOut = "report.sarif"
				}
				consolidate := cfg.Settings.ExpandSubdomains && !cfg.Settings.SplitReports
				if err := saveReports(report, targets, outDir, jsonOut, htmlOut, pdfOut, sarifOut, consolidate); err != nil {
					return err
				}
			}

			if cfg.Settings.FailOn != "" {
				threshold, err := core.ParseSeverity(cfg.Settings.FailOn)
				if err != nil {
					return err
				}
				if report.HasSeverityAtLeast(threshold) {
					return exitError{code: 1}
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&ignoreFile, "ignore", "", "YAML baseline file to suppress accepted findings")
	cmd.Flags().BoolVar(&noSave, "no-save", false, "Print to terminal only without writing report files")
	cmd.Flags().BoolVar(&noProgress, "no-progress", false, "Disable live current-task progress line")

	return cmd
}

func newDiffCmd() *cobra.Command {
	var (
		latest        bool
		outDir        string
		showUnchanged bool
		jsonOut       string
		failOnNew     string
	)

	cmd := &cobra.Command{
		Use:   "diff [old-report-or-dir] [new-report-or-dir]",
		Short: "Compare two reports (files, folders, or --latest [domain])",
		Args:  cobra.RangeArgs(0, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			var oldPath, newPath string
			var err error

			if latest {
				domain := ""
				if len(args) == 1 {
					domain = args[0]
				} else if len(args) > 1 {
					return exitError{code: 2, msg: "Usage: caly diff --latest [domain]"}
				}
				oldPath, newPath, err = core.FindLatestReports(outDir, domain)
				if err != nil {
					return err
				}
			} else {
				if len(args) != 2 {
					return exitError{code: 2, msg: "Provide 2 report paths/directories, or use --latest [domain]."}
				}
				oldPath = core.ResolveReportPath(args[0])
				newPath = core.ResolveReportPath(args[1])
			}

			oldRep, err := core.LoadReportFile(oldPath)
			if err != nil {
				return fmt.Errorf("failed to load old report: %w", err)
			}
			newRep, err := core.LoadReportFile(newPath)
			if err != nil {
				return fmt.Errorf("failed to load new report: %w", err)
			}

			diff := core.DiffReports(oldRep, newRep)
			diff.OldPath = oldPath
			diff.NewPath = newPath

			reporters.RenderDiff(os.Stdout, diff, showUnchanged)

			if jsonOut != "" {
				if err := reporters.WriteDiffJSON(diff, jsonOut); err != nil {
					return err
				}
				fmt.Printf("Diff JSON saved to %s\n", jsonOut)
			}

			if failOnNew != "" {
				threshold, err := core.ParseSeverity(failOnNew)
				if err != nil {
					return err
				}
				if diff.HasNewSeverityAtLeast(threshold) {
					return exitError{code: 1}
				}
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&latest, "latest", false, "Automatically diff the 2 latest runs for a domain in --out-dir")
	cmd.Flags().StringVar(&outDir, "out-dir", "report", "Report directory to search when using --latest")
	cmd.Flags().BoolVar(&showUnchanged, "show-unchanged", false, "Include unchanged findings in terminal output")
	cmd.Flags().StringVar(&jsonOut, "json", "", "Write diff result as JSON")
	cmd.Flags().StringVar(&failOnNew, "fail-on-new", "", "Exit with code 1 if any NEW finding meets/exceeds severity")

	return cmd
}

func newViewCmd() *cobra.Command {
	var (
		dir    string
		host   string
		port   int
		noOpen bool
	)

	cmd := &cobra.Command{
		Use:   "view",
		Short: "Launch the local web dashboard to browse saved reports and diffs",
		RunE: func(cmd *cobra.Command, args []string) error {
			return viewer.Serve(dir, host, port, !noOpen)
		},
	}

	cmd.Flags().StringVar(&dir, "dir", "report", "Directory containing saved report folders")
	cmd.Flags().StringVar(&host, "host", "127.0.0.1", "Bind host address")
	cmd.Flags().IntVar(&port, "port", 8787, "HTTP port")
	cmd.Flags().BoolVar(&noOpen, "no-open", false, "Do not open browser automatically")

	return cmd
}

type reportGroup struct {
	folderTarget core.Target
	rawTargets   []string
}

func buildReportGroups(targets []core.Target, consolidateByApex bool) []reportGroup {
	if !consolidateByApex {
		groups := make([]reportGroup, 0, len(targets))
		for _, t := range targets {
			groups = append(groups, reportGroup{
				folderTarget: t,
				rawTargets:   []string{t.Raw},
			})
		}
		return groups
	}

	order := make([]string, 0)
	byKey := make(map[string]*reportGroup)

	for _, t := range targets {
		key := t.Raw
		folderTarget := t
		if (t.Kind == core.TargetDomain || t.Kind == core.TargetURL) && t.Host != "" {
			base := t.BaseDomain()
			key = "zone:" + base
			folderTarget = core.Target{Raw: base, Kind: core.TargetDomain, Host: base}
		}
		grp, exists := byKey[key]
		if !exists {
			grp = &reportGroup{folderTarget: folderTarget}
			byKey[key] = grp
			order = append(order, key)
		}
		grp.rawTargets = append(grp.rawTargets, t.Raw)
	}

	groups := make([]reportGroup, 0, len(order))
	for _, k := range order {
		groups = append(groups, *byKey[k])
	}
	return groups
}

func saveReports(report *core.AuditReport, targets []core.Target, outDir, jsonOut, htmlOut, pdfOut, sarifOut string, consolidateByApex bool) error {
	// default to all four formats inside report/<domain>,<timestamp>/
	if jsonOut == "" && htmlOut == "" && pdfOut == "" && sarifOut == "" {
		jsonOut = "report.json"
		htmlOut = "report.html"
		pdfOut = "report.pdf"
		sarifOut = "report.sarif"
	}

	ts := reporters.FormatTimestamp(time.Now())
	groups := buildReportGroups(targets, consolidateByApex)

	for _, grp := range groups {
		sliced := report.ForTargets(grp.rawTargets)
		runDir := reporters.BuildReportDir(outDir, grp.folderTarget, ts)
		saved := make([]string, 0, 4)

		if jsonOut != "" {
			dest := reporters.ResolveOutputPath(runDir, jsonOut)
			if err := reporters.WriteJSON(sliced, dest); err != nil {
				return err
			}
			saved = append(saved, filepath.Base(dest))
		}
		if htmlOut != "" {
			dest := reporters.ResolveOutputPath(runDir, htmlOut)
			if err := reporters.WriteHTML(sliced, dest); err != nil {
				return err
			}
			saved = append(saved, filepath.Base(dest))
		}
		if pdfOut != "" {
			dest := reporters.ResolveOutputPath(runDir, pdfOut)
			if err := reporters.WritePDF(sliced, dest); err != nil {
				return err
			}
			saved = append(saved, filepath.Base(dest))
		}
		if sarifOut != "" {
			dest := reporters.ResolveOutputPath(runDir, sarifOut)
			if err := reporters.WriteSARIF(sliced, dest); err != nil {
				return err
			}
			saved = append(saved, filepath.Base(dest))
		}

		if len(saved) > 0 {
			note := ""
			if len(grp.rawTargets) > 1 {
				note = fmt.Sprintf(" [%d targets consolidated]", len(grp.rawTargets))
			}
			fmt.Printf("Reports saved to %s (%s)%s\n", runDir, strings.Join(saved, ", "), note)
		}
	}
	return nil
}
