# Enterprise Application

A small browser-based enterprise application used to demonstrate and evaluate the Local
Integration Gateway. It is plain PHP with PDO and the OpenSSL extension; **no frameworks or
third-party libraries**. All data is synthetic.

It provides:

- sign-in for clerks and administrators;
- a **single-file setup wizard** for installation;
- an invoice list with a **Print** button that prints directly on the terminal's assigned printer,
  with no PDF viewer, download or print dialog;
- invoice **PDF generation** (built-in minimal PDF writer);
- **ES256 token issuing** (JWT, RFC 7519), each token single-use and recorded in the database;
- a **terminal registry** (terminal ID, MAC address, assigned printer, active flag);
- **central validation** and **audit reporting** endpoints called by the gateway;
- the **central audit log**, stored only in the enterprise database, with an administrator viewer.

## Print flow

1. The browser asks the server for a `terminal:read` token (`api/terminal-token.php`).
2. The browser asks the gateway for terminal information (`/v1/terminal-info`).
3. The browser asks the server to prepare the job (`api/print-job.php`). The server checks that the
   terminal is registered and active, generates the invoice PDF, computes its SHA-256 hash and issues
   a `print` token bound to the terminal, the document hash and the terminal's assigned printer.
4. The browser sends the token and the PDF (base64, JSON) to the gateway (`/v1/print`).
5. The gateway checks the request and calls `api/gateway/validate.php`. The server re-verifies the
   token, checks the terminal registry using the details reported by the gateway itself, consumes the
   token exactly once and records the decision.
6. The gateway prints and reports the outcome to `api/gateway/report.php`.

## Requirements

- PHP 8.1 or later with `openssl`, `pdo_mysql` and `mbstring`
- MySQL 8 or MariaDB 10.5+
- A web server serving `public/` over HTTPS (for example Apache in XAMPP)

## Install with the setup wizard (recommended)

`dist/enterprise-app-setup.php` is a single, self-extracting installation file.

1. Install and start XAMPP (Apache, PHP 8.1+ and MySQL/MariaDB), preferably with HTTPS enabled.
2. Copy `enterprise-app-setup.php` into the web folder, e.g. `C:\xampp\htdocs`.
3. Open it in a browser, e.g. `https://enterprise.local:8443/enterprise-app-setup.php`.
4. The wizard checks the server, then asks for:
   - the installation folder and the application address (ending in `/public`);
   - the local gateway address (default `https://localhost:47321`);
   - the database connection (it can create the database);
   - the administrator account and, optionally, a clerk account.
5. It then creates the tables and sample invoices, unpacks the application, writes `config.php`,
   generates the token-signing keys, creates the accounts, adds `.htaccess` files so that only the
   `public` folder can be reached (Apache), and disables itself.
6. If PHP cannot create the signing keys (a known problem with OpenSSL configuration on some
   XAMPP installations), run `gateway.exe genkeys` in the same folder as the setup file and click
   **Install** again: the wizard uses the two key files it creates and removes them afterwards.
7. The final page shows the **public-key fingerprint**. The gateway installer on each workstation
   displays the same fingerprint, which must match before the key is trusted.

## Manual setup (alternative)

1. Run `schema.mysql.sql`, then create an application account with SELECT, INSERT and UPDATE rights.
2. Copy `config.sample.php` to `config.php` and edit it.
3. `php tools/generate-keys.php`, then `php tools/create-user.php admin1 "Test Admin" admin` (passwords: at least 8 characters).
4. Serve `public/` over HTTPS as the document root.
5. Sign in as administrator and register each terminal on the **Terminals** page.

## Rebuilding the setup file (developers)

`php tools/build-setup.php` packs the application into `dist/enterprise-app-setup.php`, using
`installer/setup-template.php` as the wizard.

## Security measures

- Prepared statements for every query; output escaped with `htmlspecialchars`.
- Session cookie is `HttpOnly`, `SameSite=Strict` and `Secure` over HTTPS; session ID regenerated at sign-in.
- CSRF token on every form and every browser API call.
- Content Security Policy allowing scripts only from the application and network calls only to
  the application and the local gateway.
- `Cache-Control: no-store` on every response, so invoices are not cached by the browser.
- Tokens: ES256 only, 60-second lifetime, unique ID, bound to scope, terminal, document hash and
  printer, consumed atomically on first use.

## Known limitations (prototype)

- The gateway endpoints (`api/gateway/*`) are not authenticated separately; a production system
  would add mutual TLS or per-terminal credentials and rate limiting.
- Terminal identifiers (host name and MAC address) can be changed by a local administrator; a
  per-terminal certificate would give stronger terminal identity.
- `schema.sqlite.sql` exists only for local development and automated testing.

## Files

| Path | Contents |
| --- | --- |
| `public/index.php` | Invoice list and print button |
| `public/terminals.php`, `public/audit.php` | Administrator pages |
| `public/api/terminal-token.php`, `public/api/print-job.php` | Browser-facing API |
| `public/api/gateway/validate.php`, `public/api/gateway/report.php` | Gateway-facing API |
| `public/assets/app.js` | Browser side of the print flow |
| `src/jwt.php` | ES256 token signing, verification and issuing |
| `src/pdf.php` | Invoice PDF generation |
| `src/audit.php` | Central audit log |
| `src/bootstrap.php`, `src/layout.php` | Shared setup, security headers, page layout |
| `public/api/public-key.php` | Publishes the token-signing public key and its fingerprint |
| `tools/` | Key generation, user creation and setup-file builder |
| `installer/setup-template.php` | The setup wizard (before the application files are embedded) |
| `dist/enterprise-app-setup.php` | Ready-built single-file installer |
