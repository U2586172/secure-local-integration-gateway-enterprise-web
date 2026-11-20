# Local Integration Gateway

A small HTTPS service that runs on an authorised Windows workstation. It lets the trusted
enterprise web application do exactly two things the browser cannot do on its own:

| Endpoint | Purpose | Token scope |
| --- | --- | --- |
| `POST /v1/terminal-info` | Return the workstation's terminal ID, host name, MAC and IP addresses and OS user | `terminal:read` |
| `POST /v1/print` | Print a PDF on the approved printer named in the token | `print` |

It uses **only the Go standard library**. Printing uses the Windows Print Spooler
(`winspool.drv`) through Go's `syscall` package, in RAW mode: the PDF is passed to the printer
unchanged, from memory, and the printer renders it (direct PDF printing). Nothing is written
to disk and no log is kept on the workstation; all events go to the enterprise audit log.

## Security checks (in order)

1. **Host header** must be in `allowed_hosts` (defence against DNS rebinding, RFC 9110).
2. **Origin header** must be in `allowed_origins` (defence against cross-site request forgery, RFC 6454).
3. **Content-Type** must be `application/json`, which forces browsers to send a CORS preflight.
4. **Token** (JWT, RFC 7519) must be signed with **ES256** by the enterprise server; the algorithm is
   fixed, never read from the token (RFC 8725). Issuer, audience, expiry, not-before, token ID and
   scope are all checked.
5. For printing: the token's **terminal ID** must match this workstation, its **printer** must be in
   `approved_printers`, the document must be a **PDF**, and its **SHA-256 hash** must match the hash in
   the token (so a stolen token cannot print a different document).
6. **Replay**: each token ID is accepted once (local cache) and is consumed centrally by the server.
7. **Central validation**: the gateway asks the enterprise server to confirm the token, check the
   terminal registry and record the request. If the server is unreachable, the gateway refuses
   (fail closed).
8. Every rejection is reported to the enterprise audit log with a reason code.

The service listens on a loopback address only and answers the browser's Private Network Access
preflight (`Access-Control-Allow-Private-Network`) for trusted origins only.

## Install on a workstation (recommended)

`dist/gateway.exe` is a single file that installs itself. The enterprise application must already be
installed (see its setup wizard), because the gateway downloads the server's public key from it.

1. Copy `gateway.exe` to the workstation.
2. Right-click it and choose **Run as administrator** (or run `gateway.exe install` from an
   Administrator command prompt).
3. Answer the wizard's questions:
   - **Address of the enterprise application**, e.g. `https://enterprise.local:8443/enterprise-app/public`
   - **CA certificate file**, only if the server uses a certificate Windows does not already trust
   - **Fingerprint check**: compare the fingerprint shown with the one on the server's setup page
     (also published at `.../api/public-key.php`) and confirm only if they match
   - **Port** (default 47321)
   - **Approved printer**: choose an installed printer, or let the wizard create
     **Gateway Test Printer** (built-in *Generic / Text Only* driver writing each job to
     `C:\PrintOutput\invoice.pdf`)
4. The installer then copies itself to `C:\Program Files\LocalGateway`, saves the public key,
   creates and trusts this computer's own HTTPS certificate, writes `config.json`, sets the gateway
   to start automatically when any user signs in, starts it and runs a self-test.
5. It finally shows the **terminal ID** and **MAC address** to register on the enterprise
   application's Terminals page. Sign out and back in so the gateway runs as the normal user.

To remove it: `gateway.exe uninstall` (Administrator). This stops the gateway, removes the automatic
start and the trusted certificate, optionally removes the test printer, and deletes the program folder.

The installer uses only the Go standard library and tools built into Windows (`certutil`, `reg`,
`taskkill` and PowerShell's printer commands). Windows may show a SmartScreen warning because the
executable is not code-signed.

## Server signing keys (fallback)

If PHP on the server cannot generate the token-signing keys, run `gateway.exe genkeys` in the
folder that contains `enterprise-app-setup.php`. It writes `token_private.pem` and
`token_public.pem` (ECDSA P-256) using Go's standard library; the setup wizard then uses them.

## Build from source

Requires Go 1.22 or later.

```
go test ./...
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/gateway.exe .
```

## Manual setup (alternative to the installer)

1. `gateway.exe gencert -cert cert.pem -key key.pem`, then `certutil -addstore -f Root cert.pem` (Administrator).
2. Copy the server's `token_public.pem` next to `gateway.exe` (never the private key).
3. Create the test printer as described above, or use an existing printer that supports direct PDF printing.
4. Copy `config.sample.json` to `config.json` and edit it.
5. Run `gateway.exe run -config config.json`.

## Configuration reference

| Setting | Meaning |
| --- | --- |
| `listen_addr` | Loopback address and port, e.g. `127.0.0.1:47321` (non-loopback addresses are refused) |
| `tls_cert_file`, `tls_key_file` | Certificate and key from `gencert` |
| `allowed_origins` | Origin(s) of the enterprise application, e.g. `https://enterprise.local:8443` |
| `allowed_hosts` | Accepted Host header values, e.g. `localhost:47321`, `127.0.0.1:47321` |
| `token_public_key_file` | Server's ES256 public key (PEM) |
| `token_issuer`, `token_audience` | Expected `iss` and `aud` claims |
| `clock_skew_seconds` | Tolerated clock difference (default 0) |
| `enterprise_validate_url`, `enterprise_report_url` | Server endpoints for central validation and audit events |
| `enterprise_ca_file` | Optional extra CA certificate for the server (test environments) |
| `enterprise_timeout_seconds` | Timeout for calls to the server (default 5) |
| `approved_printers` | Printer names this workstation may print to |
| `max_request_bytes` | Maximum request size (default 10 MB) |

## Development on non-Windows systems

The gateway builds and its security checks run on any platform. On non-Windows systems, set
`GATEWAY_DEV_PRINT_DIR` to a folder and printed documents are written there as `printed.pdf`,
simulating the Windows test printer. This is for development and automated testing only.

## Files

| File | Contents |
| --- | --- |
| `main.go` | Command-line entry (`gencert`, `run`), loopback-only HTTPS server |
| `config.go` | Configuration loading and validation |
| `handlers.go` | Endpoints, preflight, origin/host checks, print flow, rejection reporting |
| `jwt.go` | ES256 token verification |
| `replay.go` | Local replay cache |
| `enterprise.go` | Client for the server's validate and report endpoints |
| `sysinfo.go` | Terminal information |
| `print_windows.go` | Windows Print Spooler (RAW) printing |
| `print_other.go` | Development stub for non-Windows systems |
| `cert.go` | Per-workstation TLS certificate generation |
| `install_common.go` | Installation wizard: prompts, server address, public key download and fingerprint, configuration |
| `install_windows.go` | Windows installer and uninstaller (printer list and creation, certificate trust, automatic start, self-test) |
| `install_other.go` | Installer stub for non-Windows systems |
| `install_test.go` | Tests for the installer logic |
| `dist/gateway.exe` | Ready-built Windows executable (installer and gateway in one file) |
| `gateway_test.go` | Tests for legitimate requests and each attack scenario |

## Test build for the evaluation (layer analysis)

`ablation_on.go` and `ablation_off.go` add a test-only switch used in the
evaluation (dissertation Section 3.8.3). The **normal build cannot switch any check
off**. Only a build made with the `ablation` tag can:

    go build -tags ablation -o gateway-ablation.exe .

That build reads `GATEWAY_DISABLE_CHECKS` (for example `origin` or `replay`) at
start-up and prints a warning naming the checks that are off. It is used only by
`finaloutput\testing\scripts\run-ablation.ps1` and must never be installed on a real terminal.
