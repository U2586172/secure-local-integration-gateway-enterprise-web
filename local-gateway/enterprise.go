package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
)

// EnterpriseClient talks to the enterprise server, which is the single
// place where tokens are consumed, terminals are authorised and the
// audit log is stored.
type EnterpriseClient struct {
	cfg  *Config
	http *http.Client
}

// ValidateRequest asks the server to confirm and consume a token.
type ValidateRequest struct {
	Token     string       `json:"token"`
	Operation string       `json:"operation"`
	Origin    string       `json:"origin"`
	Terminal  TerminalInfo `json:"terminal"`
	DocSHA256 string       `json:"doc_sha256,omitempty"`
	Printer   string       `json:"printer,omitempty"`
}

// ValidateResponse is the server's decision.
type ValidateResponse struct {
	Valid  bool   `json:"valid"`
	Reason string `json:"reason"`
}

// ReportRequest records an outcome (success, failure or rejection) in the audit log.
type ReportRequest struct {
	JTI        string `json:"jti,omitempty"`
	Operation  string `json:"operation"`
	Outcome    string `json:"outcome"` // "success", "failed" or "rejected"
	Reason     string `json:"reason,omitempty"`
	Origin     string `json:"origin,omitempty"`
	TerminalID string `json:"terminal_id"`
	Printer    string `json:"printer,omitempty"`
	JobID      uint32 `json:"job_id,omitempty"`
}

var ErrEnterpriseUnavailable = errors.New("enterprise_server_unavailable")

func NewEnterpriseClient(cfg *Config) (*EnterpriseClient, error) {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if cfg.EnterpriseCAFile != "" {
		pemBytes, err := os.ReadFile(cfg.EnterpriseCAFile)
		if err != nil {
			return nil, fmt.Errorf("reading enterprise CA file: %w", err)
		}
		if !roots.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("enterprise CA file contains no certificates")
		}
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		Proxy:           nil, // never route token traffic through a proxy
	}
	return &EnterpriseClient{
		cfg:  cfg,
		http: &http.Client{Transport: transport, Timeout: cfg.EnterpriseTimeout()},
	}, nil
}

// Validate fails closed: any error is treated as "not valid".
func (e *EnterpriseClient) Validate(ctx context.Context, req ValidateRequest) (ValidateResponse, error) {
	var out ValidateResponse
	if err := e.post(ctx, e.cfg.EnterpriseValidateURL, req, &out); err != nil {
		return ValidateResponse{}, err
	}
	return out, nil
}

// Report sends an audit event. Errors are returned to the caller, which
// decides how to respond; the gateway never keeps a local log.
func (e *EnterpriseClient) Report(ctx context.Context, rep ReportRequest) error {
	return e.post(ctx, e.cfg.EnterpriseReportURL, rep, nil)
}

func (e *EnterpriseClient) post(ctx context.Context, url string, body any, out any) error {
	buf, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(buf))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.http.Do(req)
	if err != nil {
		return ErrEnterpriseUnavailable
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return ErrEnterpriseUnavailable
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return ErrEnterpriseUnavailable
		}
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: status %d", ErrEnterpriseUnavailable, resp.StatusCode)
	}
	return nil
}
