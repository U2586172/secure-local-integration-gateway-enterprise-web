<?php
// Creates the ES256 (ECDSA P-256) key pair used to sign gateway tokens.
// Run once on the server:  php tools/generate-keys.php
// - keys/token_private.pem stays on the server (never copy it elsewhere)
// - keys/token_public.pem is copied to each workstation for the gateway
declare(strict_types=1);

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

$dir = __DIR__ . '/../keys';
if (!is_dir($dir) && !mkdir($dir, 0700, true)) {
    fwrite(STDERR, "Cannot create $dir\n");
    exit(1);
}
$priv = "$dir/token_private.pem";
$pub = "$dir/token_public.pem";
if (file_exists($priv) && !in_array('--force', $argv, true)) {
    fwrite(STDERR, "$priv already exists. Use --force to replace it (this invalidates every gateway's public key).\n");
    exit(1);
}

[$privPem, $pubPem] = generate_ec_keypair($dir);

file_put_contents($priv, $privPem);
chmod($priv, 0600);
file_put_contents($pub, $pubPem);

echo "Private key: $priv (keep on the server only)\n";
echo "Public key:  $pub (copy to each workstation as the gateway's token_public.pem)\n";
