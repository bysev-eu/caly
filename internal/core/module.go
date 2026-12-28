package core

import "context"

type Module interface {
	Name() string
	Description() string
	SupportedTargets() []TargetKind
	Profiles() []string
	RequiresHostIP() bool
	DedupeByBaseDomain() bool
	Run(ctx context.Context, target Target) ([]Finding, error)
}

func SupportsTarget(m Module, t Target) bool {
	for _, k := range m.SupportedTargets() {
		if k == t.Kind {
			return true
		}
	}
	return false
}

func HasProfile(m Module, profile string) bool {
	for _, p := range m.Profiles() {
		if p == profile {
			return true
		}
	}
	return false
}
