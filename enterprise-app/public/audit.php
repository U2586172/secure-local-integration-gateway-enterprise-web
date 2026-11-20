<?php
// Administrator page: the central audit log (latest 200 events).
declare(strict_types=1);
require __DIR__ . '/../src/bootstrap.php';
require __DIR__ . '/../src/layout.php';

$user = require_admin();
$rows = db()->query('SELECT * FROM audit_log ORDER BY id DESC LIMIT 200')->fetchAll();
layout_header('Audit log', $user);
?>
<section class="card">
  <h1>Audit log</h1>
  <p class="hint">Times are UTC. Latest 200 events. Gateway events are reported by the local gateways; server events are decisions made here.</p>
  <div class="scroll">
  <table class="small">
    <thead><tr><th>Time</th><th>Source</th><th>Event</th><th>Operation</th><th>Outcome</th><th>Reason</th><th>User</th><th>Terminal</th><th>Printer</th><th>Token ID</th><th>Details</th></tr></thead>
    <tbody>
    <?php foreach ($rows as $r): ?>
      <tr class="<?= h($r['outcome']) ?>">
        <td><?= h($r['event_time']) ?></td>
        <td><?= h($r['source']) ?></td>
        <td><?= h($r['event_type']) ?></td>
        <td><?= h($r['operation']) ?></td>
        <td><?= h($r['outcome']) ?></td>
        <td><?= h($r['reason']) ?></td>
        <td><?= h($r['username']) ?></td>
        <td><?= h($r['terminal_id']) ?></td>
        <td><?= h($r['printer']) ?></td>
        <td class="mono"><?= h($r['jti'] ? substr($r['jti'], 0, 8) . '...' : '') ?></td>
        <td><?= h($r['details']) ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  </div>
</section>
<?php layout_footer();
