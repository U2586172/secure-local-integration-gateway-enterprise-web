// Local Integration Gateway
//
// A small HTTPS service that runs on an authorised workstation and lets a
// trusted browser-based enterprise application perform two operations:
// reading terminal information and printing a PDF on an approved printer.
// It uses only the Go standard library.
//
// Usage:
//
//	gateway install
//	gateway uninstall
//	gateway run     [-config config.json] [-background]
//	gateway gencert [-cert cert.pem] [-key key.pem] [-days 365]
package main

import (
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		// Double-clicking gateway.exe starts the installer.
		os.Args = append(os.Args, "install")
	}
	switch os.Args[1] {
	case "gencert":
		fs := flag.NewFlagSet("gencert", flag.ExitOnError)
		cert := fs.String("cert", "cert.pem", "certificate output file")
		key := fs.String("key", "key.pem", "private key output file")
		days := fs.Int("days", 365, "validity in days")
		_ = fs.Parse(os.Args[2:])
		if err := GenerateCertificate(*cert, *key, *days); err != nil {
			log.Fatalf("gencert: %v", err)
		}
		fmt.Printf("Certificate written to %s (valid %d days)\n", *cert, *days)
		fmt.Printf("Private key written to %s - keep it on this machine only\n", *key)
		fmt.Println("To trust it on this workstation only (run as Administrator):")
		fmt.Printf("  certutil -addstore -f Root %s\n", *cert)
	case "run":
		fs := flag.NewFlagSet("run", flag.ExitOnError)
		cfgPath := fs.String("config", "config.json", "configuration file")
		background := fs.Bool("background", false, "detach from the console window (used for automatic start)")
		_ = fs.Parse(os.Args[2:])
		if *background {
			hideConsole()
		}
		if err := run(*cfgPath); err != nil {
			log.Fatalf("gateway: %v", err)
		}
	case "genkeys":
		fs := flag.NewFlagSet("genkeys", flag.ExitOnError)
		dir := fs.String("dir", ".", "folder in which to write token_private.pem and token_public.pem")
		_ = fs.Parse(os.Args[2:])
		priv, pub, err := GenerateSigningKeys(*dir)
		if err != nil {
			log.Fatalf("genkeys: %v", err)
		}
		fmt.Printf("Server signing keys written:\n  %s (private - keep on the server only)\n  %s (public)\n", priv, pub)
		fmt.Println("Put both files next to enterprise-app-setup.php; the setup wizard will use them.")
	case "install":
		if err := runInstall(); err != nil {
			fmt.Fprintln(os.Stderr, "\nInstallation failed:", err)
			pause()
			os.Exit(1)
		}
		pause()
	case "uninstall":
		if err := runUninstall(); err != nil {
			fmt.Fprintln(os.Stderr, "\nUninstall failed:", err)
			os.Exit(1)
		}
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: gateway install            (Windows, Administrator: guided installation)")
	fmt.Fprintln(os.Stderr, "       gateway uninstall          (Windows, Administrator)")
	fmt.Fprintln(os.Stderr, "       gateway run [-config config.json] [-background]")
	fmt.Fprintln(os.Stderr, "       gateway gencert [-cert cert.pem] [-key key.pem] [-days 365]")
	fmt.Fprintln(os.Stderr, "       gateway genkeys [-dir .]       (server signing keys, if PHP cannot create them)")
}

// pause keeps the console window open when the installer was started by
// double-clicking, so the result can be read.
func pause() {
	fmt.Print("\nPress Enter to close...")
	var b [1]byte
	_, _ = os.Stdin.Read(b[:])
}

func run(cfgPath string) error {
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen_addr: %w", err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return errors.New("listen_addr must be a loopback IP address (e.g. 127.0.0.1:47321)")
	}
	ent, err := NewEnterpriseClient(cfg)
	if err != nil {
		return err
	}
	gw := NewGateway(cfg, ent)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           gw.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if b := ablationBanner(); b != "" {
		log.Print(b)
	}
	log.Printf("Local Integration Gateway listening on https://%s", cfg.ListenAddr)
	return srv.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile)
}
