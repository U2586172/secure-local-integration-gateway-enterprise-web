<<<<<<< HEAD
# Secure Local Integration Gateway for Enterprise Web Applications

Proof of concept for the MSc Computing individual project at the University of Huddersfield.

A browser-based enterprise application cannot print to a chosen printer or identify the
workstation it runs on. This project adds a small local gateway that does only these two jobs,
and only when the enterprise server has approved each single request with a short-lived,
single-use token bound to the terminal, the document and the printer.

## Repository layout

| Folder | Contents |
| --- | --- |
| `local-gateway/` | The gateway, written in Go using only the standard library (Windows) |
| `enterprise-app/` | The sample enterprise web application in PHP: sign-in, invoices, token issuing, central validation, terminal registry and audit log |

Each folder has its own README with set-up and build instructions.

## Quick start

1. Set up the enterprise application with XAMPP (PHP 8.1+ and MySQL/MariaDB). See `enterprise-app/README.md`.
2. Build and install the gateway on the Windows workstation:

   ```
   cd local-gateway
   go build -o dist/gateway.exe .
   ```

   See `local-gateway/README.md` for installation and configuration.

## Notes

- Signing keys, local configuration files and built binaries are not included. They are created on each machine during installation.
- All testing used synthetic invoices and test terminal details only.
=======
# secure-local-integration-gateway-enterprise-web
MSc Computing dissertation prototype: PHP enterprise web app and Go local integration gateway
>>>>>>> 0d5899f1b3b0c30bf66ee6a017a6793acbd36ab2
