//go:build !ablation

package main

// checkDisabled always returns false in the normal build. Individual
// checks can only be switched off in the separate test build (build tag
// "ablation"), which is used for the evaluation's layer analysis.
func checkDisabled(string) bool { return false }

// ablationBanner is empty in the normal build.
func ablationBanner() string { return "" }
