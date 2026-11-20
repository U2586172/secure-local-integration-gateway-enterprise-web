<?php
// Central audit log, stored only in the enterprise database.
declare(strict_types=1);

function audit(array $e): void
{
    $stmt = db()->prepare('INSERT INTO audit_log
        (event_time, source, event_type, operation, outcome, reason, jti, username, terminal_id, printer, origin, client_ip, details)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
    $stmt->execute([
        now_utc(),
        $e['source'] ?? 'server',
        $e['event_type'] ?? 'event',
        mb_substr((string) ($e['operation'] ?? ''), 0, 20),
        mb_substr((string) ($e['outcome'] ?? ''), 0, 10),
        mb_substr((string) ($e['reason'] ?? ''), 0, 60),
        isset($e['jti']) && $e['jti'] !== '' ? mb_substr((string) $e['jti'], 0, 32) : null,
        $e['username'] ?? null,
        isset($e['terminal_id']) ? mb_substr((string) $e['terminal_id'], 0, 64) : null,
        isset($e['printer']) ? mb_substr((string) $e['printer'], 0, 128) : null,
        isset($e['origin']) ? mb_substr((string) $e['origin'], 0, 200) : null,
        client_ip(),
        isset($e['details']) ? mb_substr((string) $e['details'], 0, 500) : null,
    ]);
}
