package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// SubdomainDiscoverer expands targets when --expand-subdomains is enabled.
type SubdomainDiscoverer interface {
	DiscoverSubdomains(ctx context.Context, baseDomain string) ([]string, error)
}

// ProgressEvent reports task lifecycle updates while the runner executes.
type ProgressEvent struct {
	Target     string
	Module     string
	Status     string // "running", "ok", "error", "skipped"
	Done       bool
	DurationMS int64
	Completed  int
	Total      int
}

type Runner struct {
	Registry        *Registry
	Scope           ScopePolicy
	Baseline        *BaselineFilter
	Concurrency     int
	MaxPerHost      int
	Timeout         time.Duration
	CheckDNSPrework bool
	StrictHTTPTLS   bool
	OnProgress      func(ProgressEvent)
}

func NewRunner(reg *Registry) *Runner {
	return &Runner{
		Registry:        reg,
		Concurrency:     6,
		MaxPerHost:      2,
		Timeout:         12 * time.Second,
		CheckDNSPrework: true,
		StrictHTTPTLS:   false,
	}
}

func (r *Runner) emitProgress(ev ProgressEvent) {
	if r.OnProgress != nil {
		r.OnProgress(ev)
	}
}

func resolveHostIP(ctx context.Context, host string, timeout time.Duration) (string, bool) {
	lookupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(lookupCtx, host)
	if err != nil || len(addrs) == 0 {
		return "", false
	}
	return addrs[0], true
}

// ExpandTargets runs passive subdomain discovery and appends new in-scope subdomains.
func (r *Runner) ExpandTargets(ctx context.Context, targets []Target, discoverer SubdomainDiscoverer) []Target {
	if discoverer == nil {
		return targets
	}

	seenHosts := make(map[string]bool)
	seenBases := make(map[string]bool)
	out := make([]Target, 0, len(targets))

	for _, t := range targets {
		out = append(out, t)
		if t.Host != "" {
			seenHosts[strings.ToLower(t.Host)] = true
		}
	}

	for _, t := range targets {
		if (t.Kind != TargetDomain && t.Kind != TargetURL) || t.Host == "" {
			continue
		}
		base := t.BaseDomain()
		if seenBases[base] {
			continue
		}
		seenBases[base] = true

		start := time.Now()
		r.emitProgress(ProgressEvent{
			Target: base,
			Module: "subdomains (expand)",
			Status: "running",
		})

		discCtx, cancel := context.WithTimeout(ctx, r.Timeout)
		subs, err := discoverer.DiscoverSubdomains(discCtx, base)
		cancel()

		status := "ok"
		if err != nil {
			status = "error"
		}
		r.emitProgress(ProgressEvent{
			Target:     base,
			Module:     "subdomains (expand)",
			Status:     status,
			Done:       true,
			DurationMS: time.Since(start).Milliseconds(),
		})
		if err != nil {
			continue
		}

		for _, sub := range subs {
			lowerSub := strings.ToLower(strings.TrimSpace(sub))
			if lowerSub == "" || seenHosts[lowerSub] {
				continue
			}
			// stay strictly within the target's own apex domain
			if !strings.HasSuffix(lowerSub, "."+base) {
				continue
			}
			candidate, err := ParseTarget(lowerSub)
			if err != nil {
				continue
			}
			if !r.Scope.IsAllowed(candidate) {
				continue
			}
			seenHosts[lowerSub] = true
			out = append(out, candidate)
		}
	}

	return out
}

type runJob struct {
	target  Target
	module  Module
	hostKey string
}

type dnsPreResult struct {
	ip string
	ok bool
}

func (r *Runner) Run(ctx context.Context, targets []Target, moduleNames []string, profile string) (*AuditReport, error) {
	rawTargets := make([]string, 0, len(targets))
	for _, t := range targets {
		rawTargets = append(rawTargets, t.Raw)
	}
	report := NewAuditReport(rawTargets)

	concurrency := r.Concurrency
	if concurrency < 1 {
		concurrency = 1
	}
	maxPerHost := r.MaxPerHost
	if maxPerHost < 1 {
		maxPerHost = 2
	}

	runCtx := newRunContext(ctx, targets, r.StrictHTTPTLS)
	dnsCache := make(map[string]dnsPreResult)
	dedupeSeen := make(map[string]bool)
	jobs := make([]runJob, 0)

	for _, target := range targets {
		// enforce scope allowlist before running any check
		if !r.Scope.IsAllowed(target) {
			report.Results = append(report.Results, ModuleResult{
				Module:   "scope",
				Target:   target.Raw,
				Status:   "error",
				Error:    "target rejected by scope allowlist",
				Findings: []Finding{},
			})
			continue
		}

		modules, err := r.Registry.Select(target, moduleNames, profile)
		if err != nil {
			return nil, err
		}

		// run dns A/AAAA pre-check once per host if any module needs a live IP
		resolved := dnsPreResult{ok: true}
		needsIP := false
		for _, m := range modules {
			if m.RequiresHostIP() {
				needsIP = true
				break
			}
		}
		if r.CheckDNSPrework && needsIP && (target.Kind == TargetDomain || target.Kind == TargetURL) && target.Host != "" {
			if cached, ok := dnsCache[target.Host]; ok {
				resolved = cached
			} else {
				start := time.Now()
				r.emitProgress(ProgressEvent{
					Target: target.Host,
					Module: "dns_precheck",
					Status: "running",
				})
				preTimeout := r.Timeout
				if preTimeout > 3*time.Second {
					preTimeout = 3 * time.Second
				}
				ip, ok := resolveHostIP(runCtx, target.Host, preTimeout)
				resolved = dnsPreResult{ip: ip, ok: ok}
				dnsCache[target.Host] = resolved
				r.emitProgress(ProgressEvent{
					Target:     target.Host,
					Module:     "dns_precheck",
					Status:     "ok",
					Done:       true,
					DurationMS: time.Since(start).Milliseconds(),
				})
			}
		}

		for _, m := range modules {
			if m.RequiresHostIP() && !resolved.ok {
				report.Results = append(report.Results, ModuleResult{
					Module:     m.Name(),
					Target:     target.Raw,
					Status:     "skipped",
					SkipReason: "no A/AAAA DNS record",
					Findings:   []Finding{},
				})
				continue
			}

			// deduplicate zone-wide modules (like subdomains) across sibling targets
			if m.DedupeByBaseDomain() && target.Host != "" {
				key := m.Name() + ":" + target.BaseDomain()
				if dedupeSeen[key] {
					report.Results = append(report.Results, ModuleResult{
						Module:     m.Name(),
						Target:     target.Raw,
						Status:     "skipped",
						SkipReason: fmt.Sprintf("already checked for %s", target.BaseDomain()),
						Findings:   []Finding{},
					})
					continue
				}
				dedupeSeen[key] = true
			}

			// throttle concurrent network checks hitting the same resolved IP
			hostKey := ""
			if m.RequiresHostIP() {
				hostKey = resolved.ip
				if hostKey == "" {
					hostKey = target.Host
				}
			}
			jobs = append(jobs, runJob{target: target, module: m, hostKey: hostKey})
		}
	}

	// build per-IP semaphores to avoid triggering rate limits on shared hosts
	hostSems := make(map[string]chan struct{})
	for _, job := range jobs {
		if job.hostKey != "" {
			if _, exists := hostSems[job.hostKey]; !exists {
				hostSems[job.hostKey] = make(chan struct{}, maxPerHost)
			}
		}
	}

	// execute jobs concurrently (always acquire hostSem before global sem to prevent deadlocks)
	totalJobs := len(jobs)
	completed := 0
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	var mu sync.Mutex

	for _, job := range jobs {
		wg.Add(1)
		go func(j runJob) {
			defer wg.Done()

			var hSem chan struct{}
			if j.hostKey != "" {
				hSem = hostSems[j.hostKey]
				hSem <- struct{}{}
				defer func() { <-hSem }()
			}

			sem <- struct{}{}
			defer func() { <-sem }()

			r.emitProgress(ProgressEvent{
				Target: j.target.Raw,
				Module: j.module.Name(),
				Status: "running",
				Total:  totalJobs,
			})

			res := r.runSingle(runCtx, j.module, j.target)
			mu.Lock()
			report.Results = append(report.Results, res)
			completed++
			doneCount := completed
			mu.Unlock()

			r.emitProgress(ProgressEvent{
				Target:     j.target.Raw,
				Module:     j.module.Name(),
				Status:     res.Status,
				Done:       true,
				DurationMS: res.DurationMS,
				Completed:  doneCount,
				Total:      totalJobs,
			})
		}(job)
	}
	wg.Wait()

	// sort results cleanly by target then module
	sort.Slice(report.Results, func(i, j int) bool {
		if report.Results[i].Target != report.Results[j].Target {
			return report.Results[i].Target < report.Results[j].Target
		}
		return report.Results[i].Module < report.Results[j].Module
	})

	report.ComputeSummary()
	return report, nil
}

func (r *Runner) runSingle(ctx context.Context, m Module, target Target) ModuleResult {
	start := time.Now()
	modCtx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()

	findings, err := m.Run(modCtx, target)
	elapsed := time.Since(start).Milliseconds()
	var off *OffTargetError
	if errors.As(err, &off) {
		return ModuleResult{
			Module:     m.Name(),
			Target:     target.Raw,
			Status:     "skipped",
			SkipReason: "redirects to " + off.Host,
			DurationMS: elapsed,
			Findings:   []Finding{},
		}
	}
	if err != nil {
		msg := err.Error()
		if modCtx.Err() == context.DeadlineExceeded {
			msg = fmt.Sprintf("timed out after %s", r.Timeout)
		}
		return ModuleResult{
			Module:     m.Name(),
			Target:     target.Raw,
			Status:     "error",
			DurationMS: elapsed,
			Error:      msg,
			Findings:   []Finding{},
		}
	}

	filtered := r.Baseline.Apply(findings)
	if filtered == nil {
		filtered = []Finding{}
	}
	return ModuleResult{
		Module:     m.Name(),
		Target:     target.Raw,
		Status:     "ok",
		DurationMS: elapsed,
		Findings:   filtered,
	}
}
