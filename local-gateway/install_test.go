package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func pemPublicKey(t *testing.T, pub any) (string, []byte) {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), der
}

func TestDeriveServerSettings(t *testing.T) {
	s, err := DeriveServerSettings("https://enterprise.local:8443/enterprise-app/public/")
	if err != nil {
		t.Fatal(err)
	}
	if s.Origin != "https://enterprise.local:8443" ||
		s.ValidateURL != "https://enterprise.local:8443/enterprise-app/public/api/gateway/validate.php" ||
		s.ReportURL != "https://enterprise.local:8443/enterprise-app/public/api/gateway/report.php" ||
		s.PublicKeyURL != "https://enterprise.local:8443/enterprise-app/public/api/public-key.php" {
		t.Fatalf("unexpected settings: %+v", s)
	}
	for _, bad := range []string{"", "enterprise.local", "ftp://x/y"} {
		if _, err := DeriveServerSettings(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestFetchPublicKeyAndFingerprint(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pemText, der := pemPublicKey(t, &key.PublicKey)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"public_key_pem": pemText})
	}))
	defer srv.Close()

	// Without trusting the test server's certificate the download must fail.
	plain, _ := HTTPClientWithCA("")
	if _, _, err := FetchPublicKey(plain, srv.URL); err == nil {
		t.Fatal("untrusted server certificate must be rejected")
	}

	got, fp, err := FetchPublicKey(srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	want := strings.ToUpper(hex.EncodeToString(sum[:]))
	if got != pemText || strings.ReplaceAll(fp, ":", "") != want || len(strings.Split(fp, ":")) != 32 {
		t.Fatalf("fingerprint %s does not match %s", fp, want)
	}
}

func TestFingerprintRejectsNonP256(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	pemText, _ := pemPublicKey(t, &rsaKey.PublicKey)
	if _, err := KeyFingerprint([]byte(pemText)); err == nil {
		t.Fatal("RSA key must be rejected")
	}
}

func TestBuildConfigRoundTrip(t *testing.T) {
	dir := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pemText, _ := pemPublicKey(t, &key.PublicKey)
	if err := os.WriteFile(filepath.Join(dir, "token_public.pem"), []byte(pemText), 0o644); err != nil {
		t.Fatal(err)
	}
	s, _ := DeriveServerSettings("https://enterprise.local:8443/enterprise-app/public")
	cfg := BuildConfig(dir, s, 47321, testPrinterName, "")
	cfg.TokenPublicKeyFile = filepath.Join(dir, "token_public.pem") // installer uses Windows paths
	path := filepath.Join(dir, "config.json")
	if err := WriteConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("installer-written config must load: %v", err)
	}
	if loaded.ListenAddr != "127.0.0.1:47321" || loaded.AllowedOrigins[0] != "https://enterprise.local:8443" ||
		loaded.TokenIssuer != "https://enterprise.local:8443" || loaded.ApprovedPrinters[0] != testPrinterName {
		t.Fatalf("unexpected config: %+v", loaded)
	}
}

func TestPrompter(t *testing.T) {
	var out strings.Builder
	p := NewPrompter(strings.NewReader("\nabc\n99999\n2\ny\n"), &out)
	if p.Ask("q", "def") != "def" || p.Ask("q", "") != "abc" {
		t.Fatal("Ask failed")
	}
	if p.AskInt("n", 1, 1, 5) != 2 {
		t.Fatal("AskInt should reject out-of-range values and accept 2")
	}
	if !p.Confirm("ok?", false) {
		t.Fatal("Confirm failed")
	}
}
