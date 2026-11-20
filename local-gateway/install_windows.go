//go:build windows

package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// The installer uses only the Go standard library and tools that ship
// with Windows (certutil, reg, taskkill and PowerShell's printer cmdlets).

var (
	shell32           = syscall.NewLazyDLL("shell32.dll")
	procIsUserAnAdmin = shell32.NewProc("IsUserAnAdmin")
	kernel32          = syscall.NewLazyDLL("kernel32.dll")
	procFreeConsole   = kernel32.NewProc("FreeConsole")
	procEnumPrintersW = winspool.NewProc("EnumPrintersW")
)

const runKey = `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`

func installDir() string {
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	return filepath.Join(pf, "LocalGateway")
}

// hideConsole detaches the gateway from its console window when it is
// started automatically at sign-in.
func hideConsole() {
	procFreeConsole.Call()
}

func isAdmin() bool {
	r, _, _ := procIsUserAnAdmin.Call()
	return r != 0
}

func runInstall() error {
	p := NewPrompter(os.Stdin, os.Stdout)
	fmt.Println("Local Integration Gateway - installation")
	fmt.Println("========================================")
	if !isAdmin() {
		return errors.New("please run this from an Administrator command prompt")
	}
	dir := installDir()

	// 1. Enterprise application address
	fmt.Println("\nStep 1 of 4 - Enterprise application")
	var settings ServerSettings
	for {
		addr := p.Ask("Address of the enterprise application", "https://enterprise.local:8443/enterprise-app/public")
		s, err := DeriveServerSettings(addr)
		if err == nil {
			settings = s
			break
		}
		fmt.Println("  " + err.Error())
	}
	caFile := p.Ask("CA certificate file for the server (leave blank if Windows already trusts it)", "")

	// 2. Public key, confirmed by fingerprint
	fmt.Println("\nStep 2 of 4 - Token-signing key")
	client, err := HTTPClientWithCA(caFile)
	if err != nil {
		return fmt.Errorf("CA certificate file: %w", err)
	}
	keyPEM, fp, err := FetchPublicKey(client, settings.PublicKeyURL)
	if err != nil {
		return fmt.Errorf("could not download the public key from %s: %w", settings.PublicKeyURL, err)
	}
	fmt.Println("Public key fingerprint (SHA-256):")
	fmt.Println("  " + fp)
	if !p.Confirm("Does this match the fingerprint shown on the server's setup page?", false) {
		return errors.New("installation cancelled: fingerprint not confirmed")
	}

	// 3. Port and printer
	fmt.Println("\nStep 3 of 4 - Port and printer")
	port := p.AskInt("Port for the gateway", defaultPort, 1024, 65535)
	printer, err := choosePrinter(p)
	if err != nil {
		return err
	}

	// 4. Install
	fmt.Println("\nStep 4 of 4 - Installing")
	stopRunningGateways()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	target := filepath.Join(dir, "gateway.exe")
	if !strings.EqualFold(filepath.Clean(self), filepath.Clean(target)) {
		if err := copyFile(self, target); err != nil {
			return fmt.Errorf("copying gateway.exe: %w", err)
		}
	}
	step("Installed to " + dir)

	if err := os.WriteFile(filepath.Join(dir, "token_public.pem"), []byte(keyPEM), 0o644); err != nil {
		return err
	}
	step("Saved the server's public key")

	if caFile != "" {
		data, err := os.ReadFile(caFile)
		if err != nil {
			return err
		}
		caFile = filepath.Join(dir, "enterprise_ca.pem")
		if err := os.WriteFile(caFile, data, 0o644); err != nil {
			return err
		}
	}

	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	removeTrustedCert(certPath) // replace any certificate from an earlier installation
	if err := GenerateCertificate(certPath, keyPath, 825); err != nil {
		return err
	}
	if out, err := exec.Command("certutil", "-addstore", "-f", "Root", certPath).CombinedOutput(); err != nil {
		return fmt.Errorf("trusting the certificate: %v\n%s", err, out)
	}
	step("Created and trusted this computer's HTTPS certificate")

	cfgPath := filepath.Join(dir, "config.json")
	if err := WriteConfig(cfgPath, BuildConfig(dir, settings, port, printer, caFile)); err != nil {
		return err
	}
	step("Wrote " + cfgPath)

	cmdLine := fmt.Sprintf(`"%s" run -config "%s" -background`, target, cfgPath)
	if out, err := exec.Command("reg", "add", runKey, "/v", appName, "/t", "REG_SZ", "/d", cmdLine, "/f").CombinedOutput(); err != nil {
		return fmt.Errorf("setting automatic start: %v\n%s", err, out)
	}
	step("Set to start automatically when any user signs in")

	start := exec.Command(target, "run", "-config", cfgPath, "-background")
	start.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x00000008} // DETACHED_PROCESS
	if err := start.Start(); err != nil {
		return fmt.Errorf("starting the gateway: %w", err)
	}
	_ = start.Process.Release()

	if err := selfTest(port, certPath, settings.Origin); err != nil {
		return fmt.Errorf("the gateway was installed but did not respond correctly: %w", err)
	}
	step("Self-test passed: the gateway is running and accepts the enterprise application")

	info, _ := CollectTerminalInfo()
	fmt.Println("\nInstallation complete.")
	fmt.Println("Ask an administrator to register this terminal on the enterprise application's Terminals page:")
	fmt.Printf("  Terminal ID:      %s\n", info.TerminalID)
	fmt.Printf("  MAC address(es):  %s\n", strings.Join(info.MACAddresses, ", "))
	fmt.Printf("  Assigned printer: %s\n", printer)
	fmt.Println("\nThe gateway is now running with administrator rights because it was started by the installer.")
	fmt.Println("Sign out and back in so that it runs as the normal user.")
	return nil
}

func step(msg string) { fmt.Println("  [ok] " + msg) }

// choosePrinter lists installed printers and offers to create the
// built-in test printer (Generic / Text Only driver on a file port).
func choosePrinter(p *Prompter) (string, error) {
	printers, _ := listPrinters()
	fmt.Println("Installed printers:")
	for i, name := range printers {
		fmt.Printf("  %d. %s\n", i+1, name)
	}
	createIdx := len(printers) + 1
	fmt.Printf("  %d. Create \"%s\" (saves each print job to %s)\n", createIdx, testPrinterName, testPrinterPort)
	def := createIdx
	for i, name := range printers {
		if name == testPrinterName {
			def = i + 1
		}
	}
	choice := p.AskInt("Approved printer for this terminal", def, 1, createIdx)
	if choice < createIdx {
		return printers[choice-1], nil
	}
	if err := createTestPrinter(); err != nil {
		return "", fmt.Errorf("creating the test printer: %w", err)
	}
	step("Created \"" + testPrinterName + "\"")
	return testPrinterName, nil
}

// listPrinters calls EnumPrintersW (PRINTER_INFO_4) for local and
// connected printers.
func listPrinters() ([]string, error) {
	const flags = 0x2 | 0x4 // PRINTER_ENUM_LOCAL | PRINTER_ENUM_CONNECTIONS
	var needed, returned uint32
	procEnumPrintersW.Call(flags, 0, 4, 0, 0, uintptr(unsafe.Pointer(&needed)), uintptr(unsafe.Pointer(&returned)))
	if needed == 0 {
		return nil, nil
	}
	buf := make([]byte, needed)
	r, _, e := procEnumPrintersW.Call(flags, 0, 4, uintptr(unsafe.Pointer(&buf[0])), uintptr(needed),
		uintptr(unsafe.Pointer(&needed)), uintptr(unsafe.Pointer(&returned)))
	if r == 0 {
		return nil, e
	}
	type printerInfo4 struct {
		PrinterName *uint16
		ServerName  *uint16
		Attributes  uint32
	}
	infos := unsafe.Slice((*printerInfo4)(unsafe.Pointer(&buf[0])), returned)
	names := make([]string, 0, returned)
	for _, pi := range infos {
		names = append(names, utf16PtrToString(pi.PrinterName))
	}
	return names, nil
}

func utf16PtrToString(p *uint16) string {
	if p == nil {
		return ""
	}
	var s []uint16
	for ptr := unsafe.Pointer(p); ; ptr = unsafe.Add(ptr, 2) {
		c := *(*uint16)(ptr)
		if c == 0 {
			break
		}
		s = append(s, c)
	}
	return syscall.UTF16ToString(s)
}

// createTestPrinter uses Windows' built-in PowerShell printer cmdlets.
func createTestPrinter() error {
	if err := os.MkdirAll(testPrinterFolder, 0o755); err != nil {
		return err
	}
	script := fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$port = '%s'; $name = '%s'; $driver = 'Generic / Text Only'
if (-not (Get-PrinterDriver -Name $driver -ErrorAction SilentlyContinue)) { Add-PrinterDriver -Name $driver }
if (-not (Get-PrinterPort -Name $port -ErrorAction SilentlyContinue)) { Add-PrinterPort -Name $port }
if (-not (Get-Printer -Name $name -ErrorAction SilentlyContinue)) { Add-Printer -Name $name -DriverName $driver -PortName $port }`,
		testPrinterPort, testPrinterName)
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v\n%s", err, out)
	}
	return nil
}

// selfTest connects over HTTPS using the newly created certificate and
// sends the browser's preflight request for the trusted origin.
func selfTest(port int, certPath, origin string) error {
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pemBytes)
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
		Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}}
	url := fmt.Sprintf("https://localhost:%d/v1/print", port)
	var lastErr error
	for i := 0; i < 10; i++ {
		time.Sleep(500 * time.Millisecond)
		req, _ := http.NewRequest(http.MethodOptions, url, nil)
		req.Header.Set("Origin", origin)
		req.Header.Set("Access-Control-Request-Method", "POST")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusNoContent {
			return nil
		}
		lastErr = fmt.Errorf("unexpected status %s", resp.Status)
	}
	return lastErr
}

func runUninstall() error {
	p := NewPrompter(os.Stdin, os.Stdout)
	if !isAdmin() {
		return errors.New("please run this from an Administrator command prompt")
	}
	dir := installDir()
	if !p.Confirm("Remove the Local Integration Gateway from this computer?", false) {
		return nil
	}
	stopRunningGateways()
	_ = exec.Command("reg", "delete", runKey, "/v", appName, "/f").Run()
	step("Removed automatic start")
	removeTrustedCert(filepath.Join(dir, "cert.pem"))
	step("Removed the HTTPS certificate from the trusted store")

	if p.Confirm("Also remove \""+testPrinterName+"\"?", false) {
		script := fmt.Sprintf(`Remove-Printer -Name '%s' -ErrorAction SilentlyContinue; Start-Sleep -Seconds 2; Remove-PrinterPort -Name '%s' -ErrorAction SilentlyContinue`,
			testPrinterName, testPrinterPort)
		_ = exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", script).Run()
		step("Removed the test printer")
	}

	// The running executable cannot delete itself, so the folder is removed
	// by a short-lived command after this process exits.
	cleanup := exec.Command("cmd", "/c", "ping 127.0.0.1 -n 3 > nul & rmdir /s /q \""+dir+"\"")
	cleanup.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x00000008}
	_ = cleanup.Start()
	fmt.Println("Uninstall complete. The program folder will be removed in a few seconds.")
	return nil
}

// stopRunningGateways stops other running copies of gateway.exe.
func stopRunningGateways() {
	filter := fmt.Sprintf("PID ne %d", os.Getpid())
	_ = exec.Command("taskkill", "/F", "/IM", "gateway.exe", "/FI", filter).Run()
	time.Sleep(time.Second)
}

// removeTrustedCert deletes a previously installed certificate from the
// Windows Root store, identified by its serial number.
func removeTrustedCert(certPath string) {
	data, err := os.ReadFile(certPath)
	if err != nil {
		return
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return
	}
	serial := fmt.Sprintf("%x", cert.SerialNumber)
	_ = exec.Command("certutil", "-delstore", "Root", serial).Run()
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
