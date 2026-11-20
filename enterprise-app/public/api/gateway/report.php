<?php
// Receives events from local gateways (successful prints, print failures
// and rejected requests) and stores them in the central audit log.
declare(strict_types=1);
require __DIR__ . '/../../../src/bootstrap.php';

$in = json_input(8192);
$outcome = str_field($in, 'outcome', 10);
$operation = str_field($in, 'operation', 20);
if (!in_array($outcome, ['success', 'failed', 'rejected'], true)
    || !in_array($operation, ['terminal:read', 'print'], true)) {
    json_out(400, ['error' => 'payload_invalid']);
}
$jobId = filter_var($in['job_id'] ?? null, FILTER_VALIDATE_INT);

audit([
    'source'      => 'gateway',
    'event_type'  => 'gateway_event',
    'operation'   => $operation,
    'outcome'     => $outcome,
    'reason'      => preg_replace('/[^a-z0-9_]/', '', str_field($in, 'reason', 60)),
    'jti'         => preg_replace('/[^a-f0-9]/', '', str_field($in, 'jti', 32)),
    'terminal_id' => str_field($in, 'terminal_id', 64),
    'printer'     => str_field($in, 'printer', 128) ?: null,
    'origin'      => str_field($in, 'origin', 200) ?: null,
    'details'     => $jobId ? 'spooler job ' . $jobId : null,
]);
json_out(200, ['ok' => true]);
