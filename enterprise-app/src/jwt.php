<?php
// ES256 JSON Web Tokens (RFC 7519) using PHP's OpenSSL extension only.
// Follows RFC 8725: the algorithm is fixed and never read from the token.
declare(strict_types=1);

function b64url_encode(string $bin): string
{
    return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
}

function b64url_decode(string $txt): string|false
{
    $pad = strlen($txt) % 4;
    if ($pad) {
        $txt .= str_repeat('=', 4 - $pad);
    }
    return base64_decode(strtr($txt, '-_', '+/'), true);
}

/** Converts an OpenSSL DER ECDSA signature to the 64-byte r||s form used by JWS. */
function ecdsa_der_to_raw(string $der): string
{
    $pos = 0;
    if (ord($der[$pos++]) !== 0x30) {
        throw new RuntimeException('Invalid DER signature');
    }
    $len = ord($der[$pos++]);
    if ($len & 0x80) {
        $pos += $len & 0x7f;
    }
    $out = '';
    for ($i = 0; $i < 2; $i++) {
        if (ord($der[$pos++]) !== 0x02) {
            throw new RuntimeException('Invalid DER integer');
        }
        $intLen = ord($der[$pos++]);
        $int = ltrim(substr($der, $pos, $intLen), "\x00");
        $pos += $intLen;
        $out .= str_pad($int, 32, "\x00", STR_PAD_LEFT);
    }
    return $out;
}

/** Converts a 64-byte r||s signature back to DER for openssl_verify(). */
function ecdsa_raw_to_der(string $raw): string
{
    $enc = function (string $int): string {
        $int = ltrim($int, "\x00");
        if ($int === '' || (ord($int[0]) & 0x80)) {
            $int = "\x00" . $int;
        }
        return "\x02" . chr(strlen($int)) . $int;
    };
    $body = $enc(substr($raw, 0, 32)) . $enc(substr($raw, 32, 32));
    return "\x30" . chr(strlen($body)) . $body;
}

function jwt_sign_es256(array $claims, string $privateKeyFile): string
{
    $key = openssl_pkey_get_private('file://' . $privateKeyFile);
    if ($key === false) {
        throw new RuntimeException('Cannot load token private key');
    }
    $input = b64url_encode(json_encode(['alg' => 'ES256', 'typ' => 'JWT']))
        . '.' . b64url_encode(json_encode($claims, JSON_UNESCAPED_SLASHES));
    if (!openssl_sign($input, $der, $key, OPENSSL_ALGO_SHA256)) {
        throw new RuntimeException('Signing failed');
    }
    return $input . '.' . b64url_encode(ecdsa_der_to_raw($der));
}

/**
 * Verifies signature, issuer, audience, expiry, not-before, token ID and scope.
 * Returns [claims, null] on success or [null, reason] on failure.
 */
function jwt_verify_es256(string $token, string $publicKeyFile, string $scope): array
{
    $parts = explode('.', $token);
    if (count($parts) !== 3) {
        return [null, 'token_malformed'];
    }
    $header = json_decode((string) b64url_decode($parts[0]), true);
    if (!is_array($header)) {
        return [null, 'token_malformed'];
    }
    if (($header['alg'] ?? '') !== 'ES256') {
        return [null, 'token_algorithm_not_allowed'];
    }
    $sig = b64url_decode($parts[2]);
    if ($sig === false || strlen($sig) !== 64) {
        return [null, 'token_invalid_signature'];
    }
    $key = openssl_pkey_get_public('file://' . $publicKeyFile);
    if ($key === false || openssl_verify($parts[0] . '.' . $parts[1], ecdsa_raw_to_der($sig), $key, OPENSSL_ALGO_SHA256) !== 1) {
        return [null, 'token_invalid_signature'];
    }
    $c = json_decode((string) b64url_decode($parts[1]), true);
    if (!is_array($c)) {
        return [null, 'token_malformed'];
    }
    $now = time();
    $skew = (int) config('clock_skew_seconds');
    if (($c['iss'] ?? '') !== config('token_issuer')) {
        return [null, 'token_wrong_issuer'];
    }
    if (($c['aud'] ?? '') !== config('token_audience')) {
        return [null, 'token_wrong_audience'];
    }
    if (empty($c['exp']) || $now > (int) $c['exp'] + $skew) {
        return [null, 'token_expired'];
    }
    if (!empty($c['nbf']) && $now + $skew < (int) $c['nbf']) {
        return [null, 'token_not_yet_valid'];
    }
    if (empty($c['jti']) || !is_string($c['jti'])) {
        return [null, 'token_missing_id'];
    }
    if (($c['scope'] ?? '') !== $scope) {
        return [null, 'token_scope_mismatch'];
    }
    return [$c, null];
}

/**
 * Issues a short-lived, single-use token and records it in the database
 * so that the server can later consume it exactly once.
 */
function issue_token(string $scope, string $username, array $extra = []): string
{
    $now = time();
    $ttl = (int) config('token_ttl_seconds');
    $jti = bin2hex(random_bytes(16));
    $claims = array_merge([
        'iss'   => config('token_issuer'),
        'aud'   => config('token_audience'),
        'sub'   => $username,
        'jti'   => $jti,
        'iat'   => $now,
        'nbf'   => $now,
        'exp'   => $now + $ttl,
        'scope' => $scope,
    ], $extra);

    $stmt = db()->prepare('INSERT INTO tokens (jti, scope, username, terminal_id, doc_sha256, printer, issued_at, expires_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
    $stmt->execute([
        $jti, $scope, $username,
        $extra['terminal_id'] ?? null, $extra['doc_sha256'] ?? null, $extra['printer'] ?? null,
        gmdate('Y-m-d H:i:s', $now), gmdate('Y-m-d H:i:s', $now + $ttl),
    ]);
    return jwt_sign_es256($claims, config('private_key_file'));
}

/**
 * SHA-256 fingerprint of a PEM public key (over its DER encoding), shown as
 * colon-separated upper-case hex. The gateway installer displays the same
 * value so the administrator can confirm the key before trusting it.
 */
function key_fingerprint(string $pem): string
{
    $b64 = preg_replace('/-----[A-Z ]+-----|\s+/', '', $pem);
    $der = base64_decode($b64, true);
    if ($der === false) {
        throw new RuntimeException('Invalid PEM key');
    }
    return implode(':', str_split(strtoupper(hash('sha256', $der)), 2));
}
