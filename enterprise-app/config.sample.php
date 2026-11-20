<?php
// Copy this file to config.php and adjust the values for your environment.
// config.php sits outside the web root (public/) and must never be served.

return [
    // Enterprise database (MySQL / MariaDB). The audit log lives here.
    'db' => [
        'dsn'      => 'mysql:host=127.0.0.1;dbname=enterprise_gateway;charset=utf8mb4',
        'user'     => 'gateway_app',
        'password' => 'change-me',
    ],

    // Origin (scheme://host:port) at which this application is served.
    // Must match "allowed_origins" in the gateway's config.json.
    'app_origin' => 'https://enterprise.local:8443',

    // Token settings. Issuer and audience must match the gateway config.
    'token_issuer'       => 'https://enterprise.local:8443',
    'token_audience'     => 'local-gateway',
    'token_ttl_seconds'  => 60,
    'clock_skew_seconds' => 30,

    // ES256 key pair created with tools/generate-keys.php.
    // The private key stays on the server; only the public key is
    // copied to workstations for the gateway.
    'private_key_file' => __DIR__ . '/keys/token_private.pem',
    'public_key_file'  => __DIR__ . '/keys/token_public.pem',

    // Address of the local gateway as seen from the browser.
    'gateway_url' => 'https://localhost:47321',
];
