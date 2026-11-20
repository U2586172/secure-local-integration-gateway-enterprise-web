package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"strings"
	"time"
)

const (
	opTerminalRead = "terminal:read"
	opPrint        = "print"
)

// Gateway holds the dependencies shared by all request handlers.
type Gateway struct {
	cfg        *Config
	enterprise *EnterpriseClient
	replay     *ReplayCache
	now        func() time.Time
	terminal   func() (TerminalInfo, error)
	printer    func(printer, docName string, data []byte) (uint32, error)
}

func NewGateway(cfg *Config, ent *EnterpriseClient) *Gateway {
	return &Gateway{
		cfg:        cfg,
		enterprise: ent,
		replay:     NewReplayCache(),
		now:        time.Now,
		terminal:   CollectTerminalInfo,
		printer:    PrintRaw,
	}
}

// Routes registers the gateway's endpoints. Only two operations exist,
// following the principle of least privilege.
func (g *Gateway) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("OPTIONS /v1/terminal-info", g.preflight)
	mux.HandleFunc("OPTIONS /v1/print", g.preflight)
	mux.HandleFunc("POST /v1/terminal-info", g.guard(opTerminalRead, g.handleTerminalInfo))
	mux.HandleFunc("POST /v1/print", g.guard(opPrint, g.handlePrint))
	return g.baseHeaders(mux)
}

// baseHeaders adds headers that apply to every response.
func (g *Gateway) baseHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Vary", "Origin")
		next.ServeHTTP(w, r)
	})
}

// preflight answers the browser's CORS preflight, including the
// Private Network Access header required when a web page contacts a
// local address. Only allow-listed origins receive a positive answer.
func (g *Gateway) preflight(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if !contains(g.cfg.AllowedHosts, r.Host) || !contains(g.cfg.AllowedOrigins, origin) ||
		r.Header.Get("Access-Control-Request-Method") != http.MethodPost {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", origin)
	h.Set("Access-Control-Allow-Methods", "POST")
	h.Set("Access-Control-Allow-Headers", "Content-Type")
	h.Set("Access-Control-Max-Age", "600")
	if strings.EqualFold(r.Header.Get("Access-Control-Request-Private-Network"), "true") {
		h.Set("Access-Control-Allow-Private-Network", "true")
	}
	w.WriteHeader(http.StatusNoContent)
}

// guard applies the checks common to every operation before the handler
// runs: Host header (DNS rebinding), Origin header (cross-site requests)
// and JSON content type (which forces browsers to send a preflight).
func (g *Gateway) guard(op string, next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if !checkDisabled("host") && !contains(g.cfg.AllowedHosts, r.Host) {
			g.reject(w, r, http.StatusForbidden, op, "host_not_allowed", "", "", "")
			return
		}
		if !checkDisabled("origin") && origin == "" {
			g.reject(w, r, http.StatusForbidden, op, "origin_missing", "", "", "")
			return
		}
		if !checkDisabled("origin") && !contains(g.cfg.AllowedOrigins, origin) {
			g.reject(w, r, http.StatusForbidden, op, "origin_not_allowed", origin, "", "")
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if !checkDisabled("content_type") && (err != nil || mt != "application/json") {
			g.reject(w, r, http.StatusUnsupportedMediaType, op, "content_type_not_json", origin, "", "")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, g.cfg.MaxRequestBytes)
		next(w, r, origin)
	}
}

type terminalInfoRequest struct {
	Token string `json:"token"`
}

func (g *Gateway) handleTerminalInfo(w http.ResponseWriter, r *http.Request, origin string) {
	var req terminalInfoRequest
	if err := decodeJSON(r, &req); err != nil {
		g.reject(w, r, http.StatusBadRequest, opTerminalRead, "payload_invalid", origin, "", "")
		return
	}
	claims, err := VerifyToken(req.Token, g.cfg.publicKey, g.cfg.TokenIssuer, g.cfg.TokenAudience,
		opTerminalRead, g.cfg.ClockSkew(), g.now())
	if err != nil {
		g.reject(w, r, http.StatusUnauthorized, opTerminalRead, err.Error(), origin, "", "")
		return
	}
	if !checkDisabled("replay") && !g.replay.CheckAndAdd(claims.ID, time.Unix(claims.Expiry, 0).Add(g.cfg.ClockSkew()), g.now()) {
		g.reject(w, r, http.StatusUnauthorized, opTerminalRead, "token_replayed", origin, claims.ID, "")
		return
	}
	info, err := g.terminal()
	if err != nil {
		g.reject(w, r, http.StatusInternalServerError, opTerminalRead, "terminal_info_unavailable", origin, claims.ID, "")
		return
	}
	if !g.centralValidate(w, r, ValidateRequest{
		Token: req.Token, Operation: opTerminalRead, Origin: origin, Terminal: info,
	}, claims.ID, "") {
		return
	}
	writeJSON(w, http.StatusOK, info)
}

type printRequest struct {
	Token          string `json:"token"`
	DocumentName   string `json:"document_name"`
	DocumentBase64 string `json:"document_base64"`
}

type printResponse struct {
	Status string `json:"status"`
	JobID  uint32 `json:"job_id"`
}

func (g *Gateway) handlePrint(w http.ResponseWriter, r *http.Request, origin string) {
	var req printRequest
	if err := decodeJSON(r, &req); err != nil {
		reason := "payload_invalid"
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			reason = "payload_too_large"
		}
		g.reject(w, r, http.StatusBadRequest, opPrint, reason, origin, "", "")
		return
	}
	claims, err := VerifyToken(req.Token, g.cfg.publicKey, g.cfg.TokenIssuer, g.cfg.TokenAudience,
		opPrint, g.cfg.ClockSkew(), g.now())
	if err != nil {
		g.reject(w, r, http.StatusUnauthorized, opPrint, err.Error(), origin, "", "")
		return
	}

	info, err := g.terminal()
	if err != nil {
		g.reject(w, r, http.StatusInternalServerError, opPrint, "terminal_info_unavailable", origin, claims.ID, claims.Printer)
		return
	}
	if !checkDisabled("terminal") && (claims.TerminalID == "" || claims.TerminalID != info.TerminalID) {
		g.reject(w, r, http.StatusForbidden, opPrint, "terminal_mismatch", origin, claims.ID, claims.Printer)
		return
	}
	if !checkDisabled("printer") && !contains(g.cfg.ApprovedPrinters, claims.Printer) {
		g.reject(w, r, http.StatusForbidden, opPrint, "printer_not_approved", origin, claims.ID, claims.Printer)
		return
	}

	doc, err := base64.StdEncoding.DecodeString(req.DocumentBase64)
	if err != nil || len(doc) == 0 {
		g.reject(w, r, http.StatusBadRequest, opPrint, "document_not_base64", origin, claims.ID, claims.Printer)
		return
	}
	defer wipe(doc)
	if !strings.HasPrefix(string(doc[:min(len(doc), 5)]), "%PDF-") {
		g.reject(w, r, http.StatusBadRequest, opPrint, "document_not_pdf", origin, claims.ID, claims.Printer)
		return
	}
	sum := sha256.Sum256(doc)
	docHash := hex.EncodeToString(sum[:])
	if !checkDisabled("doc_hash") && !strings.EqualFold(docHash, claims.DocSHA256) {
		g.reject(w, r, http.StatusForbidden, opPrint, "document_hash_mismatch", origin, claims.ID, claims.Printer)
		return
	}
	if !checkDisabled("replay") && !g.replay.CheckAndAdd(claims.ID, time.Unix(claims.Expiry, 0).Add(g.cfg.ClockSkew()), g.now()) {
		g.reject(w, r, http.StatusUnauthorized, opPrint, "token_replayed", origin, claims.ID, claims.Printer)
		return
	}

	if !g.centralValidate(w, r, ValidateRequest{
		Token: req.Token, Operation: opPrint, Origin: origin, Terminal: info,
		DocSHA256: docHash, Printer: claims.Printer,
	}, claims.ID, claims.Printer) {
		return
	}

	docName := sanitizeDocName(req.DocumentName)
	jobID, err := g.printer(claims.Printer, docName, doc)
	if err != nil {
		g.report(r.Context(), ReportRequest{
			JTI: claims.ID, Operation: opPrint, Outcome: "failed", Reason: "print_failed",
			Origin: origin, TerminalID: info.TerminalID, Printer: claims.Printer,
		})
		writeError(w, http.StatusBadGateway, "print_failed")
		return
	}
	g.report(r.Context(), ReportRequest{
		JTI: claims.ID, Operation: opPrint, Outcome: "success",
		Origin: origin, TerminalID: info.TerminalID, Printer: claims.Printer, JobID: jobID,
	})
	writeJSON(w, http.StatusOK, printResponse{Status: "printed", JobID: jobID})
}

// centralValidate asks the enterprise server to consume the token, check
// the terminal against its registry and record the request. The gateway
// fails closed if the server cannot be reached.
func (g *Gateway) centralValidate(w http.ResponseWriter, r *http.Request, vr ValidateRequest, jti, printer string) bool {
	res, err := g.enterprise.Validate(r.Context(), vr)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, ErrEnterpriseUnavailable.Error())
		return false
	}
	if !res.Valid {
		reason := res.Reason
		if reason == "" {
			reason = "rejected_by_enterprise_server"
		}
		// The server has already recorded its own decision.
		writeError(w, http.StatusForbidden, reason)
		return false
	}
	return true
}

// reject records a rejected request in the central audit log and replies
// with a generic error code. No request content is kept on the workstation.
func (g *Gateway) reject(w http.ResponseWriter, r *http.Request, status int, op, reason, origin, jti, printer string) {
	terminalID := ""
	if info, err := g.terminal(); err == nil {
		terminalID = info.TerminalID
	}
	if origin == "" {
		origin = r.Header.Get("Origin")
	}
	g.report(r.Context(), ReportRequest{
		JTI: jti, Operation: op, Outcome: "rejected", Reason: reason,
		Origin: origin, TerminalID: terminalID, Printer: printer,
	})
	writeError(w, status, reason)
}

func (g *Gateway) report(parent context.Context, rep ReportRequest) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), g.cfg.EnterpriseTimeout())
	defer cancel()
	_ = g.enterprise.Report(ctx, rep)
}

func decodeJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

// wipe overwrites the document in memory once it is no longer needed.
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func sanitizeDocName(name string) string {
	name = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, name)
	if name == "" {
		name = "Invoice"
	}
	if len(name) > 100 {
		name = name[:100]
	}
	return name
}
