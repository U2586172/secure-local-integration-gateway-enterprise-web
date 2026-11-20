package main

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Platform-independent parts of the installation wizard.

const (
	defaultPort       = 47321
	defaultAudience   = "local-gateway"
	testPrinterName   = "Gateway Test Printer"
	testPrinterFolder = `C:\PrintOutput`
	testPrinterPort   = `C:\PrintOutput\invoice.pdf`
	appName           = "LocalIntegrationGateway"
)

// Prompter reads answers from the console.
type Prompter struct {
	in  *bufio.Reader
	out io.Writer
}

func NewPrompter(in io.Reader, out io.Writer) *Prompter {
	return &Prompter{in: bufio.NewReader(in), out: out}
}

// Ask shows a question with an optional default and returns the answer.
func (p *Prompter) Ask(question, def string) string {
	if def != "" {
		fmt.Fprintf(p.out, "%s [%s]: ", question, def)
	} else {
		fmt.Fprintf(p.out, "%s: ", question)
	}
	line, _ := p.in.ReadString('\n')
	line = strings.TrimSpace(line)
	if line == "" {
		return def
	}
	return line
}

// Confirm asks a yes/no question.
func (p *Prompter) Confirm(question string, def bool) bool {
	d := "y/N"
	if def {
		d = "Y/n"
	}
	ans := strings.ToLower(p.Ask(question+" ("+d+")", ""))
	if ans == "" {
		return def
	}
	return ans == "y" || ans == "yes"
}

// AskInt asks for a whole number within a range.
func (p *Prompter) AskInt(question string, def, min, max int) int {
	for {
		v, err := strconv.Atoi(p.Ask(question, strconv.Itoa(def)))
		if err == nil && v >= min && v <= max {
			return v
		}
		fmt.Fprintf(p.out, "  Please enter a number from %d to %d.\n", min, max)
	}
}

// ServerSettings are derived from the enterprise application's address.
type ServerSettings struct {
	Origin       string
	ValidateURL  string
	ReportURL    string
	PublicKeyURL string
}

// DeriveServerSettings turns the application address entered by the
// administrator (e.g. https://enterprise.local:8443/enterprise-app/public)
// into the origin and endpoint URLs the gateway needs.
func DeriveServerSettings(appURL string) (ServerSettings, error) {
	u, err := url.Parse(strings.TrimSpace(appURL))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return ServerSettings{}, errors.New("enter the full address, e.g. https://enterprise.local:8443/enterprise-app/public")
	}
	base := strings.TrimRight(u.Scheme+"://"+u.Host+u.EscapedPath(), "/")
	return ServerSettings{
		Origin:       u.Scheme + "://" + u.Host,
		ValidateURL:  base + "/api/gateway/validate.php",
		ReportURL:    base + "/api/gateway/report.php",
		PublicKeyURL: base + "/api/public-key.php",
	}, nil
}

// HTTPClientWithCA returns a client that trusts the system certificates
// plus, optionally, an extra CA certificate file.
func HTTPClientWithCA(caFile string) (*http.Client, error) {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if caFile != "" {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		if !roots.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("the CA file contains no certificates")
		}
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:           nil,
			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		},
	}, nil
}

// FetchPublicKey downloads the server's token-signing public key and
// returns it with its SHA-256 fingerprint. The fingerprint is shown to the
// administrator, who compares it with the one displayed by the server's
// setup page before the key is trusted.
func FetchPublicKey(client *http.Client, keyURL string) (pemText string, fingerprint string, err error) {
	resp, err := client.Get(keyURL)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("server answered %s", resp.Status)
	}
	var body struct {
		PublicKeyPEM string `json:"public_key_pem"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&body); err != nil {
		return "", "", fmt.Errorf("unexpected response: %w", err)
	}
	fp, err := KeyFingerprint([]byte(body.PublicKeyPEM))
	if err != nil {
		return "", "", err
	}
	return body.PublicKeyPEM, fp, nil
}

// KeyFingerprint returns the SHA-256 of the key's DER encoding as
// colon-separated upper-case hex, after checking it is a P-256 key.
func KeyFingerprint(pemBytes []byte) (string, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return "", errors.New("no PEM key found")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return "", err
	}
	if _, err := loadECPublicKeyFromParsed(pub); err != nil {
		return "", err
	}
	sum := sha256.Sum256(block.Bytes)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	parts := make([]string, 0, len(h)/2)
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":"), nil
}

// BuildConfig assembles the gateway configuration written by the installer.
func BuildConfig(dir string, s ServerSettings, port int, printer, caFile string) Config {
	host := fmt.Sprintf("%d", port)
	return Config{
		ListenAddr:              "127.0.0.1:" + host,
		TLSCertFile:             dir + `\cert.pem`,
		TLSKeyFile:              dir + `\key.pem`,
		AllowedOrigins:          []string{s.Origin},
		AllowedHosts:            []string{"localhost:" + host, "127.0.0.1:" + host},
		TokenPublicKeyFile:      dir + `\token_public.pem`,
		TokenIssuer:             s.Origin,
		TokenAudience:           defaultAudience,
		ClockSkewSeconds:        30,
		EnterpriseValidateURL:   s.ValidateURL,
		EnterpriseReportURL:     s.ReportURL,
		EnterpriseCAFile:        caFile,
		EnterpriseTimeoutSecond: 5,
		ApprovedPrinters:        []string{printer},
		MaxRequestBytes:         10 << 20,
	}
}

// WriteConfig saves the configuration as indented JSON.
func WriteConfig(path string, c Config) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}
