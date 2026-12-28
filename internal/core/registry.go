package core

import (
	"fmt"
	"sort"
	"strings"
)

type Registry struct {
	modules map[string]Module
}

func NewRegistry() *Registry {
	return &Registry{modules: make(map[string]Module)}
}

func (r *Registry) Register(m Module) error {
	if m.Name() == "" {
		return fmt.Errorf("module must define a non-empty name")
	}
	r.modules[m.Name()] = m
	return nil
}

func (r *Registry) Get(name string) (Module, error) {
	m, ok := r.modules[name]
	if !ok {
		names := make([]string, 0, len(r.modules))
		for k := range r.modules {
			names = append(names, k)
		}
		sort.Strings(names)
		return nil, fmt.Errorf("unknown module %q (available: %s)", name, strings.Join(names, ", "))
	}
	return m, nil
}

func (r *Registry) All() []Module {
	names := make([]string, 0, len(r.modules))
	for k := range r.modules {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make([]Module, 0, len(names))
	for _, name := range names {
		out = append(out, r.modules[name])
	}
	return out
}

func (r *Registry) Select(target Target, moduleNames []string, profile string) ([]Module, error) {
	// explicit module list takes priority
	if len(moduleNames) > 0 {
		selected := make([]Module, 0, len(moduleNames))
		for _, name := range moduleNames {
			m, err := r.Get(name)
			if err != nil {
				return nil, err
			}
			if SupportsTarget(m, target) {
				selected = append(selected, m)
			}
		}
		return selected, nil
	}

	// filter by target compatibility and optional profile
	selected := make([]Module, 0)
	for _, m := range r.All() {
		if !SupportsTarget(m, target) {
			continue
		}
		if profile != "" && !HasProfile(m, profile) {
			continue
		}
		selected = append(selected, m)
	}
	return selected, nil
}
