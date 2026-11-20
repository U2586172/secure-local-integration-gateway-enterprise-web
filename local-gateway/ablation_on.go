//go:build ablation

package main

import (
	"os"
	"sort"
	"strings"
)

// Test build only (go build -tags ablation). Used for the layer analysis
// in the evaluation: one check at a time is switched off, and the attack it
// normally stops is repeated to see whether a later check still stops it.
//
// The checks to switch off are read once, at start-up, from the
// environment variable GATEWAY_DISABLE_CHECKS, as a comma-separated list.
// Recognised names: host, origin, content_type, terminal, printer,
// doc_hash, replay. This build must never be installed on a real terminal.

var disabledChecks = func() map[string]bool {
	m := map[string]bool{}
	for _, name := range strings.Split(os.Getenv("GATEWAY_DISABLE_CHECKS"), ",") {
		if name = strings.TrimSpace(strings.ToLower(name)); name != "" {
			m[name] = true
		}
	}
	return m
}()

func checkDisabled(name string) bool { return disabledChecks[name] }

func ablationBanner() string {
	names := make([]string, 0, len(disabledChecks))
	for n := range disabledChecks {
		names = append(names, n)
	}
	sort.Strings(names)
	if len(names) == 0 {
		return "TEST BUILD (ablation): all checks active"
	}
	return "TEST BUILD (ablation): checks DISABLED: " + strings.Join(names, ", ")
}
