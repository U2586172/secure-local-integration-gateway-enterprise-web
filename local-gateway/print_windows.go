//go:build windows

package main

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

// Windows Print Spooler API (winspool.drv), called through Go's standard
// syscall package. No third-party library or tool is involved.
var (
	winspool             = syscall.NewLazyDLL("winspool.drv")
	procOpenPrinterW     = winspool.NewProc("OpenPrinterW")
	procClosePrinter     = winspool.NewProc("ClosePrinter")
	procStartDocPrinterW = winspool.NewProc("StartDocPrinterW")
	procEndDocPrinter    = winspool.NewProc("EndDocPrinter")
	procStartPagePrinter = winspool.NewProc("StartPagePrinter")
	procEndPagePrinter   = winspool.NewProc("EndPagePrinter")
	procWritePrinter     = winspool.NewProc("WritePrinter")
)

// docInfo1 mirrors the Win32 DOC_INFO_1W structure.
type docInfo1 struct {
	DocName    *uint16
	OutputFile *uint16
	Datatype   *uint16
}

// PrintRaw sends the document to the named printer unchanged, using the
// RAW data type so that the spooler does not reinterpret it. The printer
// is expected to render the PDF itself (direct PDF printing). The
// document is passed from memory; nothing is written to disk by the gateway.
func PrintRaw(printerName, docName string, data []byte) (uint32, error) {
	if len(data) == 0 {
		return 0, errors.New("empty document")
	}
	pName, err := syscall.UTF16PtrFromString(printerName)
	if err != nil {
		return 0, err
	}
	var h syscall.Handle
	if r, _, e := procOpenPrinterW.Call(uintptr(unsafe.Pointer(pName)), uintptr(unsafe.Pointer(&h)), 0); r == 0 {
		return 0, fmt.Errorf("OpenPrinter: %v", e)
	}
	defer procClosePrinter.Call(uintptr(h))

	pDoc, _ := syscall.UTF16PtrFromString(docName)
	pType, _ := syscall.UTF16PtrFromString("RAW")
	di := docInfo1{DocName: pDoc, Datatype: pType}
	job, _, e := procStartDocPrinterW.Call(uintptr(h), 1, uintptr(unsafe.Pointer(&di)))
	if job == 0 {
		return 0, fmt.Errorf("StartDocPrinter: %v", e)
	}
	defer procEndDocPrinter.Call(uintptr(h))

	if r, _, e := procStartPagePrinter.Call(uintptr(h)); r == 0 {
		return 0, fmt.Errorf("StartPagePrinter: %v", e)
	}
	written := 0
	for written < len(data) {
		var n uint32
		chunk := data[written:]
		r, _, e := procWritePrinter.Call(uintptr(h), uintptr(unsafe.Pointer(&chunk[0])),
			uintptr(len(chunk)), uintptr(unsafe.Pointer(&n)))
		if r == 0 || n == 0 {
			return 0, fmt.Errorf("WritePrinter: %v", e)
		}
		written += int(n)
	}
	if r, _, e := procEndPagePrinter.Call(uintptr(h)); r == 0 {
		return 0, fmt.Errorf("EndPagePrinter: %v", e)
	}
	return uint32(job), nil
}
