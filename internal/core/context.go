package core

import (
	"context"
	"sync"
)

type runCtxKey struct{}

type zoneTracker struct {
	apexInRun map[string]bool
	mu        sync.Mutex
	claimed   map[string]bool
}

type runContextState struct {
	strictHTTPTLS bool
	zones         *zoneTracker
}

func newRunContext(ctx context.Context, targets []Target, strictHTTPTLS bool) context.Context {
	apex := make(map[string]bool)
	for _, t := range targets {
		if (t.Kind == TargetDomain || t.Kind == TargetURL) && t.Host != "" && !t.IsSubdomain() {
			apex[t.BaseDomain()] = true
		}
	}
	state := &runContextState{
		strictHTTPTLS: strictHTTPTLS,
		zones: &zoneTracker{
			apexInRun: apex,
			claimed:   make(map[string]bool),
		},
	}
	return context.WithValue(ctx, runCtxKey{}, state)
}

// StrictHTTPTLS reports whether HTTP inspection modules should reject expired/self-signed certs.
func StrictHTTPTLS(ctx context.Context) bool {
	if state, ok := ctx.Value(runCtxKey{}).(*runContextState); ok && state != nil {
		return state.strictHTTPTLS
	}
	return false
}

// ShouldReportZoneFinding prevents duplicate apex-inherited DNS findings across sibling subdomains.
func ShouldReportZoneFinding(ctx context.Context, target Target, ruleKey string) bool {
	if !target.IsSubdomain() {
		return true
	}
	state, ok := ctx.Value(runCtxKey{}).(*runContextState)
	if !ok || state == nil || state.zones == nil {
		return true
	}

	base := target.BaseDomain()
	if state.zones.apexInRun[base] {
		return false
	}

	claimKey := base + ":" + ruleKey
	state.zones.mu.Lock()
	defer state.zones.mu.Unlock()
	if state.zones.claimed[claimKey] {
		return false
	}
	state.zones.claimed[claimKey] = true
	return true
}
