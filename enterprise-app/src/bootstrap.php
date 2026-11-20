<?php
// Shared setup for every page and API endpoint.
declare(strict_types=1);

$configFile = __DIR__ . '/../config.php';
if (!is_file($configFile)) {
    http_response_code(500);
    exit('config.php is missing. Copy config.sample.php to config.php and edit it.');
}
$CONFIG = require $configFile;

require_once __DIR__ . '/jwt.php';
require_once __DIR__ . '/pdf.php';
require_once __DIR__ . '/audit.php';

date_default_timezone_set('UTC');

function config(string $key)
{
    global $CONFIG;
    return $CONFIG[$key];
}

function db(): PDO
{
    static $pdo = null;
    if ($pdo === null) {
        $c = config('db');
        $pdo = new PDO($c['dsn'], $c['user'] ?? null, $c['password'] ?? null, [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false,
        ]);
    }
    return $pdo;
}

/** Current UTC time as a database DATETIME string. */
function now_utc(int $offsetSeconds = 0): string
{
    return gmdate('Y-m-d H:i:s', time() + $offsetSeconds);
}

function client_ip(): string
{
    return $_SERVER['REMOTE_ADDR'] ?? '';
}

function h(?string $s): string
{
    return htmlspecialchars((string) $s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

// ---------------------------------------------------------------- sessions

function start_session(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'secure'   => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    session_name('ENTSESSID');
    session_start();
}

function current_user(): ?array
{
    start_session();
    return $_SESSION['user'] ?? null;
}

function require_login(): array
{
    $u = current_user();
    if ($u === null) {
        header('Location: login.php');
        exit;
    }
    return $u;
}

function require_admin(): array
{
    $u = require_login();
    if ($u['role'] !== 'admin') {
        http_response_code(403);
        exit('Administrator access required.');
    }
    return $u;
}

function csrf_token(): string
{
    start_session();
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf'];
}

function check_csrf(?string $token): bool
{
    start_session();
    return is_string($token) && !empty($_SESSION['csrf']) && hash_equals($_SESSION['csrf'], $token);
}

// ---------------------------------------------------------------- responses

/** Security headers for HTML pages. The page may only talk to itself and the local gateway. */
function page_headers(): void
{
    $gw = config('gateway_url');
    header("Content-Security-Policy: default-src 'self'; connect-src 'self' $gw; img-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: no-referrer');
    header('Cache-Control: no-store');
}

function json_out(int $status, array $data): void
{
    http_response_code($status);
    header('Content-Type: application/json');
    header('Cache-Control: no-store');
    header('X-Content-Type-Options: nosniff');
    echo json_encode($data, JSON_UNESCAPED_SLASHES);
    exit;
}

/** Reads a JSON request body; only POST with application/json is accepted. */
function json_input(int $maxBytes = 65536): array
{
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        json_out(405, ['error' => 'method_not_allowed']);
    }
    $type = strtolower(trim(explode(';', $_SERVER['CONTENT_TYPE'] ?? '')[0]));
    if ($type !== 'application/json') {
        json_out(415, ['error' => 'content_type_not_json']);
    }
    $raw = file_get_contents('php://input', false, null, 0, $maxBytes + 1);
    if ($raw === false || strlen($raw) > $maxBytes) {
        json_out(413, ['error' => 'payload_too_large']);
    }
    $data = json_decode($raw, true);
    if (!is_array($data)) {
        json_out(400, ['error' => 'payload_invalid']);
    }
    return $data;
}

function str_field(array $a, string $key, int $max = 200): string
{
    $v = $a[$key] ?? '';
    if (!is_string($v)) {
        return '';
    }
    return mb_substr($v, 0, $max);
}
