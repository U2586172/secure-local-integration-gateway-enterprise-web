<?php
/*
 * Enterprise Application - setup wizard
 *
 * A single, self-extracting installation file. Copy it into the web
 * server's document folder (e.g. C:\xampp\htdocs), open it in a browser
 * and follow the steps. It checks the server, creates the database
 * tables, unpacks the application, writes config.php, generates the
 * token-signing keys, creates the first accounts, protects the private
 * folders and then disables itself.
 *
 * The application files are embedded after __halt_compiler() below.
 */
declare(strict_types=1);

const SETUP_VERSION = '1.0';
const MIN_PHP = '8.1.0';
const REQUIRED_EXT = ['openssl', 'pdo_mysql', 'mbstring', 'json'];
$lockFile = __DIR__ . DIRECTORY_SEPARATOR . 'enterprise-app-setup.lock';

session_name('ENTSETUP');
session_start();
if (empty($_SESSION['setup_csrf'])) {
    $_SESSION['setup_csrf'] = bin2hex(random_bytes(32));
}
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'");

function e(?string $s): string
{
    return htmlspecialchars((string) $s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function page(string $title, string $body): void
{
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        . '<meta name="viewport" content="width=device-width, initial-scale=1">'
        . '<title>' . e($title) . '</title><style>'
        . 'body{margin:0;font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:1.5;color:#1f2a37;background:#f4f6f8}'
        . 'header{background:#1f3a5f;color:#fff;padding:14px 24px;font-weight:bold}'
        . 'main{max-width:760px;margin:24px auto;padding:0 16px}'
        . '.card{background:#fff;border:1px solid #d9dee5;border-radius:6px;padding:20px 24px;margin-bottom:18px}'
        . 'h1{font-size:22px;margin:0 0 12px}h2{font-size:17px;margin:0 0 10px}'
        . 'label{display:block;margin-bottom:12px;font-size:14px}'
        . 'input[type=text],input[type=password]{display:block;width:100%;box-sizing:border-box;margin-top:4px;padding:8px;border:1px solid #d9dee5;border-radius:4px;font:inherit}'
        . '.row{display:grid;grid-template-columns:1fr 1fr;gap:0 16px}@media(max-width:600px){.row{grid-template-columns:1fr}}'
        . 'button{background:#1f3a5f;color:#fff;border:0;border-radius:4px;padding:10px 18px;font:inherit;cursor:pointer}'
        . '.ok{color:#1e6b3a}.warn{color:#9a5b00}.bad{color:#9b1c1c;font-weight:bold}.hint{color:#5b6776;font-size:13px;margin-top:-6px}'
        . '.msg{padding:10px 12px;border-radius:4px;margin-bottom:12px}.err{background:#fbeaea;color:#9b1c1c}.good{background:#e7f4ec;color:#1e6b3a}'
        . '.fp{font-family:Consolas,monospace;font-size:16px;background:#eef2f7;padding:10px;border-radius:4px;word-break:break-all}'
        . 'table{border-collapse:collapse;width:100%}td{padding:4px 8px;border-bottom:1px solid #eef0f3}'
        . '</style></head><body><header>Enterprise Application - Setup</header><main>' . $body . '</main></body></html>';
    exit;
}

if (is_file($lockFile)) {
    page('Already installed', '<div class="card"><h1>Already installed</h1><p>The application has already been installed and this setup file is disabled. Delete <code>'
        . e(basename(__FILE__)) . '</code> from the server.</p></div>');
}

// ------------------------------------------------------------------ payload

function payload(): array
{
    $raw = file_get_contents(__FILE__, false, null, __COMPILER_HALT_OFFSET__);
    $data = json_decode(trim((string) $raw), true);
    if (!is_array($data) || empty($data['files'])) {
        throw new RuntimeException('The embedded application files are missing or damaged.');
    }
    return $data;
}

// ------------------------------------------------------------------ checks

function requirements(): array
{
    $checks = [];
    $checks[] = ['PHP ' . MIN_PHP . ' or later (found ' . PHP_VERSION . ')', version_compare(PHP_VERSION, MIN_PHP, '>=')];
    foreach (REQUIRED_EXT as $ext) {
        $checks[] = ["PHP extension: $ext", extension_loaded($ext)];
    }
    $checks[] = ['This folder is writable (' . __DIR__ . ')', is_writable(__DIR__)];
    $checks[] = ['Secure connection (HTTPS) - optional for testing on one computer; needed when the server and workstations are separate', is_https()];
    return $checks;
}

function is_https(): bool
{
    return (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (($_SERVER['SERVER_PORT'] ?? '') === '443');
}

function default_app_url(): string
{
    $scheme = is_https() ? 'https' : 'http';
    $host = $_SERVER['HTTP_HOST'] ?? 'localhost';
    $dir = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '/')), '/');
    return "$scheme://$host$dir/enterprise-app/public";
}

// ------------------------------------------------------------------ install steps

/**
 * Generates an ECDSA P-256 key pair and returns [private PEM, public PEM].
 *
 * PHP on Windows (e.g. XAMPP) often cannot load OpenSSL's configuration
 * file, which makes key generation fail. Three attempts are made: PHP's
 * default configuration, an openssl.cnf found in the PHP/XAMPP folders,
 * and a minimal configuration written next to this script. If all fail,
 * keys can be created with "gateway.exe genkeys" instead (see install()).
 */
function generate_ec_keypair(string $workDir): array
{
    $found = null;
    $candidates = [];
    if (getenv('OPENSSL_CONF')) {
        $candidates[] = getenv('OPENSSL_CONF');
    }
    foreach ([php_ini_loaded_file() ? dirname(php_ini_loaded_file()) : '', PHP_BINARY ? dirname(PHP_BINARY) : ''] as $d) {
        if ($d !== '') {
            array_push($candidates, "$d/extras/ssl/openssl.cnf", "$d/../apache/conf/openssl.cnf", "$d/../php/extras/ssl/openssl.cnf");
        }
    }
    array_push($candidates, 'C:/xampp/php/extras/ssl/openssl.cnf', 'C:/xampp/apache/conf/openssl.cnf');
    foreach ($candidates as $f) {
        if (@is_file($f) && @is_readable($f)) {
            $found = str_replace('\\', '/', (string) realpath($f));
            break;
        }
    }
    $minimal = rtrim(str_replace('\\', '/', $workDir), '/') . '/openssl-minimal.cnf';
    @file_put_contents($minimal, "[ req ]\ndefault_bits = 2048\ndistinguished_name = req_dn\n[ req_dn ]\n");

    $attempts = ['default configuration' => null];
    if ($found) {
        $attempts["configuration $found"] = $found;
    }
    if (is_file($minimal)) {
        $attempts['minimal configuration'] = $minimal;
    }
    $report = [];
    foreach ($attempts as $label => $conf) {
        while (openssl_error_string() !== false) {
            // clear earlier OpenSSL errors
        }
        // private_key_bits is ignored for EC keys, but some PHP versions check it
        $cfg = ['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1', 'private_key_bits' => 2048];
        if ($conf !== null) {
            $cfg['config'] = $conf;
        }
        $key = @openssl_pkey_new($cfg);
        if ($key !== false && @openssl_pkey_export($key, $privPem, null, $cfg)) {
            @unlink($minimal);
            return [$privPem, openssl_pkey_get_details($key)['key']];
        }
        $errs = [];
        while (($e = openssl_error_string()) !== false) {
            $errs[] = $e;
        }
        $report[] = "$label: " . ($errs ? implode('; ', $errs) : 'unknown error');
    }
    @unlink($minimal);
    throw new RuntimeException("PHP could not create the signing keys (" . implode(' | ', $report) . ').');
}

/** Loads a pre-generated key pair (from gateway.exe genkeys) and checks that it is a matching P-256 pair. */
function load_pregenerated_keypair(string $privFile, string $pubFile): array
{
    $privPem = (string) file_get_contents($privFile);
    $pubPem = (string) file_get_contents($pubFile);
    $priv = openssl_pkey_get_private($privPem);
    $pub = openssl_pkey_get_public($pubPem);
    if ($priv === false || $pub === false) {
        throw new RuntimeException('The pre-generated key files could not be read.');
    }
    $dPriv = openssl_pkey_get_details($priv);
    $dPub = openssl_pkey_get_details($pub);
    if (($dPriv['ec']['curve_name'] ?? '') !== 'prime256v1' || $dPriv['key'] !== $dPub['key']) {
        throw new RuntimeException('The pre-generated key files are not a matching P-256 key pair.');
    }
    // Prove the pair works before using it.
    if (!openssl_sign('test', $sig, $priv, OPENSSL_ALGO_SHA256) || openssl_verify('test', $sig, $pub, OPENSSL_ALGO_SHA256) !== 1) {
        throw new RuntimeException('The pre-generated key pair failed a signing test.');
    }
    return [$privPem, $pubPem];
}

function install(array $in): array
{
    $p = payload();

    // Validate input
    $dir = rtrim($in['install_dir'], '\\/');
    if ($dir === '') {
        throw new InvalidArgumentException('Choose an installation folder.');
    }
    if (file_exists($dir) && count(scandir($dir)) > 2) {
        throw new InvalidArgumentException("The folder $dir already exists and is not empty.");
    }
    $u = parse_url($in['app_url']);
    if (!$u || empty($u['scheme']) || empty($u['host']) || !in_array($u['scheme'], ['http', 'https'], true)) {
        throw new InvalidArgumentException('Enter the full application address, e.g. https://enterprise.local:8443/enterprise-app/public');
    }
    $origin = $u['scheme'] . '://' . $u['host'] . (isset($u['port']) ? ':' . $u['port'] : '');
    $gw = parse_url($in['gateway_url']);
    if (!$gw || ($gw['scheme'] ?? '') !== 'https' || empty($gw['host'])) {
        throw new InvalidArgumentException('The gateway address must start with https://, e.g. https://localhost:47321');
    }
    $gatewayUrl = 'https://' . $gw['host'] . (isset($gw['port']) ? ':' . $gw['port'] : '');
    if (!preg_match('/^[A-Za-z0-9_]{1,64}$/', $in['db_name'])) {
        throw new InvalidArgumentException('The database name may contain only letters, digits and underscores.');
    }
    foreach ([['admin', true], ['clerk', false]] as [$role, $required]) {
        $user = $in["{$role}_user"];
        if ($user === '' && !$required) {
            continue;
        }
        if (!preg_match('/^[A-Za-z0-9._-]{3,50}$/', $user)) {
            throw new InvalidArgumentException("The $role user name must be 3-50 letters, digits, dots, dashes or underscores.");
        }
        if (strlen($in["{$role}_pass"]) < 8) {
            throw new InvalidArgumentException("The $role password must be at least 8 characters.");
        }
        if ($in["{$role}_pass"] !== $in["{$role}_pass2"]) {
            throw new InvalidArgumentException("The two $role passwords do not match.");
        }
    }

    // Database: connect, optionally create, and make sure it is empty
    $dsnServer = sprintf('mysql:host=%s;port=%d;charset=utf8mb4', $in['db_host'], (int) $in['db_port']);
    $pdo = new PDO($dsnServer, $in['db_user'], $in['db_pass'], [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    if (!empty($in['create_db'])) {
        $pdo->exec("CREATE DATABASE IF NOT EXISTS `{$in['db_name']}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
    }
    $pdo->exec("USE `{$in['db_name']}`");
    if ($pdo->query("SHOW TABLES LIKE 'tokens'")->fetch()) {
        throw new InvalidArgumentException("The database {$in['db_name']} already contains the application's tables. Use an empty database.");
    }

    // Generate the signing keys before changing anything, so that a
    // failure here leaves no partial installation behind.
    $preGenPriv = __DIR__ . DIRECTORY_SEPARATOR . 'token_private.pem';
    $preGenPub = __DIR__ . DIRECTORY_SEPARATOR . 'token_public.pem';
    if (is_file($preGenPriv) && is_file($preGenPub)) {
        [$privPem, $pubPem] = load_pregenerated_keypair($preGenPriv, $preGenPub);
    } else {
        try {
            [$privPem, $pubPem] = generate_ec_keypair(__DIR__);
        } catch (RuntimeException $ex) {
            throw new RuntimeException($ex->getMessage() . ' Workaround: in this folder (' . __DIR__ . '), run "gateway.exe genkeys" from the gateway package, then click Install again. The installer will use the two key files it creates.');
        }
    }

    // Unpack the application files
    if (!is_dir($dir) && !mkdir($dir, 0755, true)) {
        throw new RuntimeException("Cannot create $dir.");
    }
    foreach ($p['files'] as $rel => $b64) {
        if (str_contains($rel, '..') || str_starts_with($rel, '/')) {
            throw new RuntimeException('Unsafe path in package.');
        }
        $target = $dir . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $rel);
        if (!is_dir(dirname($target))) {
            mkdir(dirname($target), 0755, true);
        }
        file_put_contents($target, base64_decode($b64));
    }

    // Create tables
    $schema = file_get_contents($dir . DIRECTORY_SEPARATOR . 'schema.mysql.sql');
    $schema = preg_replace('/^\s*(CREATE DATABASE|USE)\b[^;]*;/mi', '', $schema);
    $schema = preg_replace('/^\s*--.*$/m', '', $schema);
    foreach (array_filter(array_map('trim', explode(';', $schema))) as $stmt) {
        $pdo->exec($stmt);
    }

    // Signing keys
    $keys = $dir . DIRECTORY_SEPARATOR . 'keys';
    if (!is_dir($keys)) {
        mkdir($keys, 0700, true);
    }
    file_put_contents($keys . DIRECTORY_SEPARATOR . 'token_private.pem', $privPem);
    @chmod($keys . DIRECTORY_SEPARATOR . 'token_private.pem', 0600);
    file_put_contents($keys . DIRECTORY_SEPARATOR . 'token_public.pem', $pubPem);

    // Configuration
    $config = [
        'db' => [
            'dsn'      => sprintf('mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4', $in['db_host'], (int) $in['db_port'], $in['db_name']),
            'user'     => $in['db_user'],
            'password' => $in['db_pass'],
        ],
        'app_origin'         => $origin,
        'token_issuer'       => $origin,
        'token_audience'     => 'local-gateway',
        'token_ttl_seconds'  => 60,
        'clock_skew_seconds' => 30,
        'private_key_file'   => $keys . DIRECTORY_SEPARATOR . 'token_private.pem',
        'public_key_file'    => $keys . DIRECTORY_SEPARATOR . 'token_public.pem',
        'gateway_url'        => $gatewayUrl,
    ];
    file_put_contents($dir . DIRECTORY_SEPARATOR . 'config.php',
        "<?php\n// Written by the setup wizard on " . gmdate('Y-m-d H:i:s') . " UTC\nreturn " . var_export($config, true) . ";\n");

    // Accounts
    $ins = $pdo->prepare('INSERT INTO users (username, password_hash, full_name, role, active) VALUES (?, ?, ?, ?, 1)');
    $ins->execute([$in['admin_user'], password_hash($in['admin_pass'], PASSWORD_DEFAULT), $in['admin_name'] ?: 'Administrator', 'admin']);
    if ($in['clerk_user'] !== '') {
        $ins->execute([$in['clerk_user'], password_hash($in['clerk_pass'], PASSWORD_DEFAULT), $in['clerk_name'] ?: 'Clerk', 'clerk']);
    }

    // Protect everything except public/ (Apache). Other web servers must be
    // configured to serve only the public folder.
    file_put_contents($dir . DIRECTORY_SEPARATOR . '.htaccess', "# Only the public folder may be served\nRequire all denied\n");
    file_put_contents($dir . DIRECTORY_SEPARATOR . 'public' . DIRECTORY_SEPARATOR . '.htaccess', "Require all granted\nOptions -Indexes\n");

    return [
        'dir'         => $dir,
        'app_url'     => rtrim($in['app_url'], '/'),
        'origin'      => $origin,
        'fingerprint' => implode(':', str_split(strtoupper(hash('sha256', base64_decode(preg_replace('/-----[A-Z ]+-----|\s+/', '', $pubPem)))), 2)),
        'version'     => $p['version'] ?? '',
    ];
}

/** Best-effort check that private files cannot be downloaded. */
function protection_check(string $appUrl): ?bool
{
    $url = preg_replace('#/public/?$#', '', $appUrl) . '/keys/README.txt';
    $ctx = stream_context_create([
        'http' => ['method' => 'GET', 'timeout' => 5, 'ignore_errors' => true],
        'ssl'  => ['verify_peer' => false, 'verify_peer_name' => false], // own server only
    ]);
    $headers = @get_headers($url, false, $ctx);
    if (!$headers) {
        return null;
    }
    return !preg_match('#\s200\s#', $headers[0]);
}

// ------------------------------------------------------------------ request handling

$fields = [
    'install_dir' => __DIR__ . DIRECTORY_SEPARATOR . 'enterprise-app',
    'app_url'     => default_app_url(),
    'gateway_url' => 'https://localhost:47321',
    'db_host' => '127.0.0.1', 'db_port' => '3306', 'db_name' => 'enterprise_gateway',
    'db_user' => 'root', 'db_pass' => '', 'create_db' => '1',
    'admin_user' => 'admin', 'admin_name' => 'Administrator', 'admin_pass' => '12345678', 'admin_pass2' => '12345678',
    'clerk_user' => 'clerk1', 'clerk_name' => 'Billing Clerk', 'clerk_pass' => '12345678', 'clerk_pass2' => '12345678',
];
$error = '';

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    foreach ($fields as $k => $v) {
        $fields[$k] = $k === 'create_db' ? (isset($_POST[$k]) ? '1' : '') : trim((string) ($_POST[$k] ?? ''));
    }
    if (!hash_equals($_SESSION['setup_csrf'], (string) ($_POST['csrf'] ?? ''))) {
        $error = 'The form expired. Please submit it again.';
    } elseif (in_array(false, array_column(array_slice(requirements(), 0, -1), 1), true)) {
        $error = 'Please fix the failed requirements first.';
    } else {
        try {
            $r = install($fields);
            file_put_contents($lockFile, 'Installed ' . gmdate('c') . " to {$r['dir']}\n");
            @unlink(__DIR__ . DIRECTORY_SEPARATOR . 'token_private.pem');
            @unlink(__DIR__ . DIRECTORY_SEPARATOR . 'token_public.pem');
            $selfDeleted = @unlink(__FILE__);
            $prot = protection_check($r['app_url']);
            $protMsg = $prot === true ? '<p class="ok">Checked: private files (configuration and keys) cannot be downloaded.</p>'
                : ($prot === false ? '<p class="bad">Warning: private files can be downloaded. Configure the web server to serve only the public folder.</p>'
                : '<p class="hint">Could not check folder protection automatically. Make sure only the public folder is served.</p>');
            page('Setup complete',
                '<div class="card"><h1>Setup complete</h1><p class="msg good">The Enterprise Application was installed in <code>' . e($r['dir']) . '</code>.</p>'
                . '<p>Open the application: <a href="' . e($r['app_url'] . '/login.php') . '">' . e($r['app_url'] . '/login.php') . '</a></p>' . $protMsg . '</div>'
                . '<div class="card"><h2>Token-signing key fingerprint</h2><p>The gateway installer on each workstation shows a fingerprint. It must match this one exactly:</p>'
                . '<div class="fp">' . e($r['fingerprint']) . '</div></div>'
                . '<div class="card"><h2>Next steps</h2><ol>'
                . '<li>On each workstation, run <code>gateway.exe install</code> as Administrator and enter this address when asked: <code>' . e($r['app_url']) . '</code></li>'
                . '<li>Sign in as the administrator, open <b>Terminals</b> and register each workstation with the terminal ID and MAC address shown by the gateway installer.</li>'
                . '<li>Sign in as the clerk and print an invoice.</li></ol>'
                . ($selfDeleted ? '<p class="hint">This setup file has deleted itself.</p>'
                    : '<p class="bad">Delete ' . e(basename(__FILE__)) . ' from the server. It is already disabled.</p>')
                . '</div>');
        } catch (Throwable $ex) {
            $error = $ex instanceof PDOException ? 'Database error: ' . $ex->getMessage() : $ex->getMessage();
        }
    }
}

// ------------------------------------------------------------------ form

$checks = '';
foreach (requirements() as [$label, $ok]) {
    $optional = str_starts_with($label, 'Secure connection');
    $status = $ok ? '<td class="ok">OK</td>' : ($optional ? '<td class="warn">Not in use (recommended)</td>' : '<td class="bad">Missing</td>');
    $checks .= '<tr><td>' . e($label) . '</td>' . $status . '</tr>';
}
$f = fn(string $k) => e($fields[$k]);
$csrf = e($_SESSION['setup_csrf']);
$checked = $fields['create_db'] ? 'checked' : '';
$html = <<<HTML
<div class="card"><h1>Install the Enterprise Application</h1>
<p>This wizard installs the application on this web server. PHP, MySQL or MariaDB and the web server must already be running (for example XAMPP).</p>
<h2>1. Server check</h2><table>$checks</table></div>
<form method="post" autocomplete="off">
<input type="hidden" name="csrf" value="$csrf">
<div class="card"><h2>2. Location and addresses</h2>
<label>Installation folder<input type="text" name="install_dir" value="{$f('install_dir')}" required></label>
<p class="hint">Must be new or empty. The application's public pages are in its "public" sub-folder.</p>
<label>Application address (as users will type it, ending in /public)<input type="text" name="app_url" value="{$f('app_url')}" required></label>
<label>Local gateway address<input type="text" name="gateway_url" value="{$f('gateway_url')}" required></label></div>
<div class="card"><h2>3. Database (MySQL / MariaDB)</h2>
<div class="row"><label>Host<input type="text" name="db_host" value="{$f('db_host')}" required></label>
<label>Port<input type="text" name="db_port" value="{$f('db_port')}" required></label></div>
<div class="row"><label>Database name<input type="text" name="db_name" value="{$f('db_name')}" required></label>
<label style="margin-top:28px"><input type="checkbox" name="create_db" value="1" $checked> Create the database if it does not exist</label></div>
<div class="row"><label>Database user<input type="text" name="db_user" value="{$f('db_user')}" required></label>
<label>Database password<input type="password" autocomplete="new-password" name="db_pass" value="{$f('db_pass')}"></label></div>
<p class="hint">For production use a dedicated database account with SELECT, INSERT and UPDATE rights only.</p></div>
<div class="card"><h2>4. Administrator account</h2>
<p class="hint">Test passwords are pre-filled as 12345678. Change them for any real deployment.</p>
<div class="row"><label>User name<input type="text" name="admin_user" value="{$f('admin_user')}" required></label>
<label>Full name<input type="text" name="admin_name" value="{$f('admin_name')}"></label></div>
<div class="row"><label>Password (at least 8 characters)<input type="password" autocomplete="new-password" name="admin_pass" value="{$f('admin_pass')}" required></label>
<label>Repeat password<input type="password" autocomplete="new-password" name="admin_pass2" value="{$f('admin_pass2')}" required></label></div></div>
<div class="card"><h2>5. Clerk account (optional)</h2>
<div class="row"><label>User name (leave blank to skip)<input type="text" name="clerk_user" value="{$f('clerk_user')}"></label>
<label>Full name<input type="text" name="clerk_name" value="{$f('clerk_name')}"></label></div>
<div class="row"><label>Password<input type="password" autocomplete="new-password" name="clerk_pass" value="{$f('clerk_pass')}"></label>
<label>Repeat password<input type="password" autocomplete="new-password" name="clerk_pass2" value="{$f('clerk_pass2')}"></label></div></div>
<div class="card">%ERROR%<button type="submit">Install</button></div>
</form>
HTML;
$errHtml = $error !== '' ? '<p class="msg err">' . e($error) . '</p>' : '';
page('Enterprise Application - Setup', str_replace('%ERROR%', $errHtml, $html));
__halt_compiler();
