package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"
)

// Config holds the gateway settings loaded from config.json.
type Config struct {
	// ListenAddr must be a loopback address so the gateway is never reachable from the network.
	ListenAddr string `json:"listen_addr"`
	// TLS certificate and key generated per workstation (see "gencert").
	TLSCertFile string `json:"tls_cert_file"`
	TLSKeyFile  string `json:"tls_key_file"`
	// Web origins (scheme://host[:port]) of the trusted enterprise application.
	AllowedOrigins []string `json:"allowed_origins"`
	// Accepted values of the HTTP Host header (defence against DNS rebinding).
	AllowedHosts []string `json:"allowed_hosts"`
	// Public key (PEM) of the enterprise server, used to verify ES256 tokens.
	TokenPublicKeyFile string `json:"token_public_key_file"`
	TokenIssuer        string `json:"token_issuer"`
	TokenAudience      string `json:"token_audience"`
	// Tolerated clock difference between server and workstation.
	ClockSkewSeconds int `json:"clock_skew_seconds"`
	// Enterprise server endpoints used for central validation and audit reporting.
	EnterpriseValidateURL string `json:"enterprise_validate_url"`
	EnterpriseReportURL   string `json:"enterprise_report_url"`
	// Optional extra CA certificate (PEM) for the enterprise server, e.g. in a test environment.
	EnterpriseCAFile        string `json:"enterprise_ca_file"`
	EnterpriseTimeoutSecond int    `json:"enterprise_timeout_seconds"`
	// Printers this workstation may print to.
	ApprovedPrinters []string `json:"approved_printers"`
	// Maximum accepted request body size in bytes.
	MaxRequestBytes int64 `json:"max_request_bytes"`

	publicKey *ecdsa.PublicKey
}

func (c *Config) ClockSkew() time.Duration {
	return time.Duration(c.ClockSkewSeconds) * time.Second
}

func (c *Config) EnterpriseTimeout() time.Duration {
	if c.EnterpriseTimeoutSecond <= 0 {
		return 5 * time.Second
	}
	return time.Duration(c.EnterpriseTimeoutSecond) * time.Second
}

// LoadConfig reads and validates the configuration file.
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config: %w", err)
	}
	var c Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	key, err := loadECPublicKey(c.TokenPublicKeyFile)
	if err != nil {
		return nil, err
	}
	c.publicKey = key
	return &c, nil
}

func (c *Config) validate() error {
	switch {
	case c.ListenAddr == "":
		return errors.New("config: listen_addr is required")
	case len(c.AllowedOrigins) == 0:
		return errors.New("config: at least one allowed origin is required")
	case len(c.AllowedHosts) == 0:
		return errors.New("config: at least one allowed host is required")
	case c.TokenIssuer == "" || c.TokenAudience == "":
		return errors.New("config: token_issuer and token_audience are required")
	case c.EnterpriseValidateURL == "" || c.EnterpriseReportURL == "":
		return errors.New("config: enterprise validate and report URLs are required")
	case len(c.ApprovedPrinters) == 0:
		return errors.New("config: at least one approved printer is required")
	}
	if c.MaxRequestBytes <= 0 {
		c.MaxRequestBytes = 10 << 20
	}
	if c.ClockSkewSeconds < 0 {
		c.ClockSkewSeconds = 0
	}
	return nil
}

func loadECPublicKey(path string) (*ecdsa.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading token public key: %w", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("token public key: no PEM block found")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("token public key: %w", err)
	}
	return loadECPublicKeyFromParsed(pub)
}

func loadECPublicKeyFromParsed(pub any) (*ecdsa.PublicKey, error) {
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok || ec.Curve.Params().Name != "P-256" {
		return nil, errors.New("token public key must be an ECDSA P-256 key (ES256)")
	}
	return ec, nil
}

func contains(list []string, v string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}
