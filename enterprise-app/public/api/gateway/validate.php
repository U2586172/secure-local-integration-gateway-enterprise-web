<?php
// Central validation called by the local gateway before every operation.
// The server re-verifies the token, checks the terminal against its
// registry, consumes the token exactly once and records the decision in
// the audit log. The gateway proceeds only if "valid" is true.
declare(strict_types=1);
require __DIR__ . '/../../../src/bootstrap.php';

$in = json_input();
$token     = str_field($in, 'token', 4096);
$operation = str_field($in, 'operation', 20);
$origin    = str_field($in, 'origin', 200);
$terminal  = is_array($in['terminal'] ?? null) ? $in['terminal'] : [];
$terminalId = strtoupper(str_field($terminal, 'terminal_id', 64));
$macs = array_map('strtoupper', array_filter((array) ($terminal['mac_addresses'] ?? []), 'is_string'));
$docHash = strtolower(str_field($in, 'doc_sha256', 64));
$printer = str_field($in, 'printer', 128);

$claims = null;
$decide = function (bool $valid, string $reason = '') use (&$claims, $operation, $origin, $terminalId, $printer, $terminal) {
    audit([
        'event_type' => 'validation', 'operation' => $operation,
        'outcome' => $valid ? 'success' : 'rejected', 'reason' => $reason,
        'jti' => $claims['jti'] ?? null, 'username' => $claims['sub'] ?? null,
        'terminal_id' => $terminalId, 'printer' => $printer ?: null, 'origin' => $origin,
        'details' => 'os_user ' . str_field($terminal, 'os_user', 100),
    ]);
    json_out(200, ['valid' => $valid, 'reason' => $reason]);
};

if (!in_array($operation, ['terminal:read', 'print'], true)) {
    $decide(false, 'operation_unknown');
}
[$claims, $err] = jwt_verify_es256($token, config('public_key_file'), $operation);
if ($err !== null) {
    $decide(false, $err);
}
if ($origin !== config('app_origin')) {
    $decide(false, 'origin_not_allowed');
}

$stmt = db()->prepare('SELECT * FROM tokens WHERE jti = ?');
$stmt->execute([$claims['jti']]);
$row = $stmt->fetch();
if (!$row || $row['scope'] !== $operation) {
    $decide(false, 'token_unknown');
}
if ($row['used_at'] !== null) {
    $decide(false, 'token_already_used');
}

if ($operation === 'print') {
    $stmt = db()->prepare('SELECT * FROM terminals WHERE terminal_id = ? AND active = 1');
    $stmt->execute([$terminalId]);
    $reg = $stmt->fetch();
    if (!$reg || !in_array(strtoupper($reg['mac_address']), $macs, true)) {
        $decide(false, 'terminal_not_registered');
    }
    if (($claims['terminal_id'] ?? '') !== $terminalId || $row['terminal_id'] !== $terminalId) {
        $decide(false, 'terminal_mismatch');
    }
    if (($claims['doc_sha256'] ?? '') !== $docHash || $row['doc_sha256'] !== $docHash) {
        $decide(false, 'document_hash_mismatch');
    }
    if (($claims['printer'] ?? '') !== $printer || $row['printer'] !== $printer || $reg['printer_name'] !== $printer) {
        $decide(false, 'printer_not_assigned');
    }
}

// Consume the token atomically: only one request can ever succeed.
$stmt = db()->prepare('UPDATE tokens SET used_at = ? WHERE jti = ? AND used_at IS NULL AND expires_at >= ?');
$stmt->execute([now_utc(), $claims['jti'], now_utc(-(int) config('clock_skew_seconds'))]);
if ($stmt->rowCount() !== 1) {
    $decide(false, 'token_already_used');
}
$decide(true);
