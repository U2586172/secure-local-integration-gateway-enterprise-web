-- Enterprise database for the Local Integration Gateway prototype (MySQL 8 / MariaDB 10.5+)
-- All data is synthetic.

CREATE DATABASE IF NOT EXISTS enterprise_gateway CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE enterprise_gateway;

-- Application users (created with tools/create-user.php)
CREATE TABLE users (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    username      VARCHAR(50)  NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    full_name     VARCHAR(100) NOT NULL,
    role          VARCHAR(10)  NOT NULL DEFAULT 'clerk',  -- 'clerk' or 'admin'
    active        TINYINT(1)   NOT NULL DEFAULT 1
);

-- Registry of authorised terminals and the printer assigned to each
CREATE TABLE terminals (
    id           INT AUTO_INCREMENT PRIMARY KEY,
    terminal_id  VARCHAR(64)  NOT NULL UNIQUE,   -- upper-case host name reported by the gateway
    mac_address  VARCHAR(17)  NOT NULL,          -- e.g. 00:1A:2B:3C:4D:5E
    printer_name VARCHAR(128) NOT NULL,          -- must also be approved in the gateway config
    location     VARCHAR(100) NOT NULL DEFAULT '',
    active       TINYINT(1)   NOT NULL DEFAULT 1,
    created_at   DATETIME     NOT NULL
);

-- Synthetic invoices
CREATE TABLE invoices (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    invoice_no    VARCHAR(20)   NOT NULL UNIQUE,
    customer_name VARCHAR(100)  NOT NULL,
    description   VARCHAR(200)  NOT NULL,
    amount        DECIMAL(12,2) NOT NULL,
    currency      CHAR(3)       NOT NULL DEFAULT 'GBP',
    issued_on     DATE          NOT NULL
);

-- Every token issued, so that each can be used exactly once
CREATE TABLE tokens (
    jti         CHAR(32)     NOT NULL PRIMARY KEY,
    scope       VARCHAR(20)  NOT NULL,             -- 'terminal:read' or 'print'
    username    VARCHAR(50)  NOT NULL,
    terminal_id VARCHAR(64)  NULL,
    doc_sha256  CHAR(64)     NULL,
    printer     VARCHAR(128) NULL,
    issued_at   DATETIME     NOT NULL,
    expires_at  DATETIME     NOT NULL,
    used_at     DATETIME     NULL
);

-- Central audit log: server decisions and events reported by gateways
CREATE TABLE audit_log (
    id          BIGINT AUTO_INCREMENT PRIMARY KEY,
    event_time  DATETIME     NOT NULL,
    source      VARCHAR(10)  NOT NULL,             -- 'server' or 'gateway'
    event_type  VARCHAR(30)  NOT NULL,             -- token_issued, validation, gateway_event
    operation   VARCHAR(20)  NOT NULL,
    outcome     VARCHAR(10)  NOT NULL,             -- success, rejected, failed
    reason      VARCHAR(60)  NOT NULL DEFAULT '',
    jti         CHAR(32)     NULL,
    username    VARCHAR(50)  NULL,
    terminal_id VARCHAR(64)  NULL,
    printer     VARCHAR(128) NULL,
    origin      VARCHAR(200) NULL,
    client_ip   VARCHAR(45)  NULL,
    details     VARCHAR(500) NULL,
    INDEX idx_audit_time (event_time),
    INDEX idx_audit_jti (jti)
);

INSERT INTO invoices (invoice_no, customer_name, description, amount, currency, issued_on) VALUES
('INV-1001', 'Test Customer A', 'Consultation and administration fee', 150.00, 'GBP', '2026-10-01'),
('INV-1002', 'Test Customer B', 'Laboratory services (synthetic)',     420.50, 'GBP', '2026-10-02'),
('INV-1003', 'Test Customer C', 'Imaging services (synthetic)',        980.00, 'GBP', '2026-10-03');
