//go:build !windows

package main

import "errors"

// The installer targets Windows workstations only.

func runInstall() error {
	return errors.New("the installer runs on Windows only")
}

func runUninstall() error {
	return errors.New("the uninstaller runs on Windows only")
}

func hideConsole() {}
