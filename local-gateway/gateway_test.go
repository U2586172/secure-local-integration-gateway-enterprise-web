package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testOrigin   = "https://enterprise.local:8443"
	testHost     = "localhost:47321"
	testIssuer   = "https://enterprise.local:8443"
	testAudience = "local-gateway"
	testPrinter  = "Gateway Test Printer"
	testTerminal = "COUNTER-01"
)

var testPDF = []byte("%PDF-1.4\n% test invoice\n%%EOF\n")

// fakeEnterprise records audit events and answers validation requests.
type fakeEnterprise struct {
	mu       sync.Mutex
	used     map[string]bool
	reports  []ReportRequest
	validate []ValidateRequest
	down     bool
}

func (f *fakeEnterprise) server(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/validate", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.down {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var vr ValidateRequest
		_ = json.NewDecoder(r.Body).Decode(&vr)
		f.validate = append(f.validate, vr)
		parts := strings.Split(vr.Token, ".")
		payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
		var c Claims
		_ = json.Unmarshal(payload, &c)
		res := ValidateResponse{Valid: true}
		if f.used[c.ID] {
			res = ValidateResponse{Valid: false, Reason: "token_already_used"}
		}
		f.used[c.ID] = true
		_ = json.NewEncoder(w).Encode(res)
	})
	mux.HandleFunc("/report", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		var rep ReportRequest
		_ = json.NewDecoder(r.Body).Decode(&rep)
		f.reports = append(f.reports, rep)
	})
	return httptest.NewServer(mux)
}

func (f *fakeEnterprise) lastReport() ReportRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reports) == 0 {
		return ReportRequest{}
	}
	return f.reports[len(f.reports)-1]
}

type harness struct {
	gw      *Gateway
	key     *ecdsa.PrivateKey
	ent     *fakeEnterprise
	printed [][]byte
	now     time.Time
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	fe := &fakeEnterprise{used: map[string]bool{}}
	srv := fe.server(t)
	t.Cleanup(srv.Close)
	cfg := &Config{
		AllowedOrigins: []string{testOrigin}, AllowedHosts: []string{testHost, "127.0.0.1:47321"},
		TokenIssuer: testIssuer, TokenAudience: testAudience, ClockSkewSeconds: 30,
		EnterpriseValidateURL: srv.URL + "/validate", EnterpriseReportURL: srv.URL + "/report",
		ApprovedPrinters: []string{testPrinter}, MaxRequestBytes: 1 << 20, publicKey: &key.PublicKey,
	}
	ent, err := NewEnterpriseClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{key: key, ent: fe, now: time.Unix(1_800_000_000, 0)}
	h.gw = NewGateway(cfg, ent)
	h.gw.now = func() time.Time { return h.now }
	h.gw.terminal = func() (TerminalInfo, error) {
		return TerminalInfo{TerminalID: testTerminal, Hostname: "counter-01"}, nil
	}
	h.gw.printer = func(p, n string, d []byte) (uint32, error) {
		h.printed = append(h.printed, append([]byte(nil), d...))
		return 7, nil
	}
	return h
}

func (h *harness) sign(t *testing.T, claims map[string]any, alg string) string {
	t.Helper()
	header, _ := json.Marshal(map[string]string{"alg": alg, "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	input := b64.EncodeToString(header) + "." + b64.EncodeToString(payload)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, h.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + b64.EncodeToString(sig)
}

func (h *harness) claims(scope, jti string) map[string]any {
	sum := sha256.Sum256(testPDF)
	c := map[string]any{
		"iss": testIssuer, "aud": testAudience, "sub": "clerk", "jti": jti,
		"iat": h.now.Unix(), "nbf": h.now.Unix(), "exp": h.now.Unix() + 60, "scope": scope,
	}
	if scope == opPrint {
		c["terminal_id"] = testTerminal
		c["doc_sha256"] = hex.EncodeToString(sum[:])
		c["printer"] = testPrinter
	}
	return c
}

func (h *harness) do(method, path, origin, host string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(body)
	req := httptest.NewRequest(method, path, &buf)
	req.Host = host
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.gw.Routes().ServeHTTP(rec, req)
	return rec
}

func printBody(token string, doc []byte) map[string]string {
	return map[string]string{"token": token, "document_name": "INV-1001",
		"document_base64": base64.StdEncoding.EncodeToString(doc)}
}

func errorCode(rec *httptest.ResponseRecorder) string {
	var m map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &m)
	return m["error"]
}

func TestLegitimatePrint(t *testing.T) {
	h := newHarness(t)
	tok := h.sign(t, h.claims(opPrint, "jti-1"), "ES256")
	rec := h.do("POST", "/v1/print", testOrigin, testHost, printBody(tok, testPDF))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	if len(h.printed) != 1 || !bytes.Equal(h.printed[0], testPDF) {
		t.Fatal("document was not printed unchanged")
	}
	if got := h.ent.lastReport(); got.Outcome != "success" || got.JTI != "jti-1" {
		t.Fatalf("expected success report, got %+v", got)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != testOrigin {
		t.Fatal("missing CORS header for allowed origin")
	}
}

func TestLegitimateTerminalInfo(t *testing.T) {
	h := newHarness(t)
	tok := h.sign(t, h.claims(opTerminalRead, "jti-t1"), "ES256")
	rec := h.do("POST", "/v1/terminal-info", testOrigin, testHost, map[string]string{"token": tok})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), testTerminal) {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
}

func TestRejections(t *testing.T) {
	cases := []struct {
		name, origin, host, reason string
		status                     int
		mutate                     func(h *harness) (string, []byte)
	}{
		{"forged origin", "https://evil.example", testHost, "origin_not_allowed", 403, nil},
		{"missing origin", "", testHost, "origin_missing", 403, nil},
		{"dns rebinding host", testOrigin, "attacker.example:47321", "host_not_allowed", 403, nil},
		{"invalid signature", testOrigin, testHost, "token_invalid_signature", 401, func(h *harness) (string, []byte) {
			tok := h.sign(t, h.claims(opPrint, "jti-x"), "ES256")
			return tok[:len(tok)-4] + "AAAA", testPDF
		}},
		{"alg none", testOrigin, testHost, "token_algorithm_not_allowed", 401, func(h *harness) (string, []byte) {
			return h.sign(t, h.claims(opPrint, "jti-x"), "none"), testPDF
		}},
		{"expired token", testOrigin, testHost, "token_expired", 401, func(h *harness) (string, []byte) {
			c := h.claims(opPrint, "jti-x")
			c["exp"] = h.now.Unix() - 120
			return h.sign(t, c, "ES256"), testPDF
		}},
		{"wrong scope", testOrigin, testHost, "token_scope_mismatch", 401, func(h *harness) (string, []byte) {
			return h.sign(t, h.claims(opTerminalRead, "jti-x"), "ES256"), testPDF
		}},
		{"other terminal", testOrigin, testHost, "terminal_mismatch", 403, func(h *harness) (string, []byte) {
			c := h.claims(opPrint, "jti-x")
			c["terminal_id"] = "COUNTER-99"
			return h.sign(t, c, "ES256"), testPDF
		}},
		{"unapproved printer", testOrigin, testHost, "printer_not_approved", 403, func(h *harness) (string, []byte) {
			c := h.claims(opPrint, "jti-x")
			c["printer"] = "Some Other Printer"
			return h.sign(t, c, "ES256"), testPDF
		}},
		{"swapped document", testOrigin, testHost, "document_hash_mismatch", 403, func(h *harness) (string, []byte) {
			return h.sign(t, h.claims(opPrint, "jti-x"), "ES256"), []byte("%PDF-1.4\n% another document\n")
		}},
		{"not a pdf", testOrigin, testHost, "document_not_pdf", 400, func(h *harness) (string, []byte) {
			return h.sign(t, h.claims(opPrint, "jti-x"), "ES256"), []byte("MZ executable")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			tok, doc := h.sign(t, h.claims(opPrint, "jti-ok"), "ES256"), testPDF
			if tc.mutate != nil {
				tok, doc = tc.mutate(h)
			}
			rec := h.do("POST", "/v1/print", tc.origin, tc.host, printBody(tok, doc))
			if rec.Code != tc.status || errorCode(rec) != tc.reason {
				t.Fatalf("got %d %q, want %d %q", rec.Code, errorCode(rec), tc.status, tc.reason)
			}
			if len(h.printed) != 0 {
				t.Fatal("rejected request must not print")
			}
			if got := h.ent.lastReport(); got.Outcome != "rejected" || got.Reason != tc.reason {
				t.Fatalf("rejection not reported centrally: %+v", got)
			}
			if tc.origin != testOrigin && rec.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Fatal("CORS header must not be sent to untrusted origins")
			}
		})
	}
}

func TestReplayedToken(t *testing.T) {
	h := newHarness(t)
	tok := h.sign(t, h.claims(opPrint, "jti-r"), "ES256")
	if rec := h.do("POST", "/v1/print", testOrigin, testHost, printBody(tok, testPDF)); rec.Code != 200 {
		t.Fatalf("first use failed: %d", rec.Code)
	}
	rec := h.do("POST", "/v1/print", testOrigin, testHost, printBody(tok, testPDF))
	if rec.Code != http.StatusUnauthorized || errorCode(rec) != "token_replayed" || len(h.printed) != 1 {
		t.Fatalf("replay not blocked: %d %s", rec.Code, errorCode(rec))
	}
}

func TestEnterpriseUnavailableFailsClosed(t *testing.T) {
	h := newHarness(t)
	h.ent.down = true
	tok := h.sign(t, h.claims(opPrint, "jti-d"), "ES256")
	rec := h.do("POST", "/v1/print", testOrigin, testHost, printBody(tok, testPDF))
	if rec.Code != http.StatusServiceUnavailable || len(h.printed) != 0 {
		t.Fatalf("expected fail-closed 503, got %d", rec.Code)
	}
}

func TestPreflight(t *testing.T) {
	h := newHarness(t)
	req := httptest.NewRequest("OPTIONS", "/v1/print", nil)
	req.Host = testHost
	req.Header.Set("Origin", testOrigin)
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Private-Network", "true")
	rec := httptest.NewRecorder()
	h.gw.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Private-Network") != "true" {
		t.Fatalf("preflight failed: %d %v", rec.Code, rec.Header())
	}
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	h.gw.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("preflight from untrusted origin must be refused: %d", rec.Code)
	}
}

func TestNonJSONContentTypeRejected(t *testing.T) {
	h := newHarness(t)
	req := httptest.NewRequest("POST", "/v1/print", strings.NewReader("token=x"))
	req.Host = testHost
	req.Header.Set("Origin", testOrigin)
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()
	h.gw.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415, got %d", rec.Code)
	}
}
