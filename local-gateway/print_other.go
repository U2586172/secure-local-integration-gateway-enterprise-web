//go:build !windows

package main

import (
	"errors"
	"os"
	"path/filepath"
)

// PrintRaw is only implemented for Windows, the target platform of the
// prototype. For development and automated testing on other systems, set
// GATEWAY_DEV_PRINT_DIR to a folder: the document is then written there
// unchanged, simulating the Windows test printer on a file port.
func PrintRaw(printerName, docName string, data []byte) (uint32, error) {
	dir := os.Getenv("GATEWAY_DEV_PRINT_DIR")
	if dir == "" {
		return 0, errors.New("printing is only supported on Windows")
	}
	if err := os.WriteFile(filepath.Join(dir, "printed.pdf"), data, 0o600); err != nil {
		return 0, err
	}
	return 1, nil
}
