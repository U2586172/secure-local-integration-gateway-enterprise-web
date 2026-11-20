<?php
// Prepares a print job: checks that the terminal is registered, generates
// the invoice PDF and issues a single-use print token bound to the
// terminal, the document (SHA-256 hash) and the terminal's assigned printer.
//
// The terminal details arrive via the browser and are therefore only used
// to prepare the job. They are verified again, authoritatively, when the
// gateway itself calls api/gateway/validate.php.
declare(strict_types=1);
require __DIR__ . '/../../src/bootstrap.php';

$user = current_user();
if ($user === null) {
    json_out(401, ['error' => 'not_logged_in']);
}
if (!check_csrf($_SERVER['HTTP_X_CSRF_TOKEN'] ?? null)) {
    json_out(403, ['error' => 'csrf_check_failed']);
}
$in = json_input();

$invoiceId = filter_var($in['invoice_id'] ?? null, FILTER_VALIDATE_INT);
$terminal = is_array($in['terminal'] ?? null) ? $in['terminal'] : [];
$terminalId = strtoupper(str_field($terminal, 'terminal_id', 64));
$macs = array_map('strtoupper', array_filter((array) ($terminal['mac_addresses'] ?? []), 'is_string'));

if ($invoiceId === false || $terminalId === '') {
    json_out(400, ['error' => 'payload_invalid']);
}

$stmt = db()->prepare('SELECT * FROM invoices WHERE id = ?');
$stmt->execute([$invoiceId]);
$invoice = $stmt->fetch();
if (!$invoice) {
    json_out(404, ['error' => 'invoice_not_found']);
}

$stmt = db()->prepare('SELECT * FROM terminals WHERE terminal_id = ? AND active = 1');
$stmt->execute([$terminalId]);
$reg = $stmt->fetch();
if (!$reg || !in_array(strtoupper($reg['mac_address']), $macs, true)) {
    audit([
        'event_type' => 'token_issued', 'operation' => 'print', 'outcome' => 'rejected',
        'reason' => 'terminal_not_registered', 'username' => $user['username'],
        'terminal_id' => $terminalId, 'origin' => config('app_origin'),
    ]);
    json_out(403, ['error' => 'terminal_not_registered']);
}

$pdf = invoice_pdf($invoice, $terminalId, $user['username']);
$hash = hash('sha256', $pdf);

$token = issue_token('print', $user['username'], [
    'terminal_id' => $terminalId,
    'doc_sha256'  => $hash,
    'printer'     => $reg['printer_name'],
]);
$claims = json_decode((string) b64url_decode(explode('.', $token)[1]), true);
audit([
    'event_type' => 'token_issued', 'operation' => 'print', 'outcome' => 'success',
    'jti' => $claims['jti'], 'username' => $user['username'], 'terminal_id' => $terminalId,
    'printer' => $reg['printer_name'], 'origin' => config('app_origin'),
    'details' => 'invoice ' . $invoice['invoice_no'] . ', sha256 ' . $hash,
]);

json_out(200, [
    'token'           => $token,
    'document_name'   => 'Invoice ' . $invoice['invoice_no'],
    'document_base64' => base64_encode($pdf),
]);
