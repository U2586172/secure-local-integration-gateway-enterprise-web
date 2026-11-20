<?php
// Administrator page: register terminals and assign each one a printer.
declare(strict_types=1);
require __DIR__ . '/../src/bootstrap.php';
require __DIR__ . '/../src/layout.php';

$user = require_admin();
$msg = '';
$err = '';

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    if (!check_csrf($_POST['csrf'] ?? null)) {
        $err = 'Session expired. Please try again.';
    } elseif (($_POST['action'] ?? '') === 'add') {
        $tid = strtoupper(trim((string) ($_POST['terminal_id'] ?? '')));
        $mac = strtoupper(trim((string) ($_POST['mac_address'] ?? '')));
        $printer = trim((string) ($_POST['printer_name'] ?? ''));
        $loc = trim((string) ($_POST['location'] ?? ''));
        if (!preg_match('/^[A-Z0-9-]{1,64}$/', $tid)) {
            $err = 'Terminal ID must be the computer name (letters, digits and hyphens).';
        } elseif (!preg_match('/^([0-9A-F]{2}:){5}[0-9A-F]{2}$/', $mac)) {
            $err = 'MAC address must look like 00:1A:2B:3C:4D:5E.';
        } elseif ($printer === '') {
            $err = 'Printer name is required.';
        } else {
            try {
                db()->prepare('INSERT INTO terminals (terminal_id, mac_address, printer_name, location, active, created_at) VALUES (?, ?, ?, ?, 1, ?)')
                    ->execute([$tid, $mac, $printer, $loc, now_utc()]);
                audit(['event_type' => 'admin', 'operation' => 'terminal', 'outcome' => 'success', 'reason' => 'terminal_registered',
                       'username' => $user['username'], 'terminal_id' => $tid, 'printer' => $printer]);
                $msg = "Terminal $tid registered.";
            } catch (PDOException $e) {
                $err = 'That terminal is already registered.';
            }
        }
    } elseif (($_POST['action'] ?? '') === 'toggle') {
        $id = (int) ($_POST['id'] ?? 0);
        db()->prepare('UPDATE terminals SET active = 1 - active WHERE id = ?')->execute([$id]);
        audit(['event_type' => 'admin', 'operation' => 'terminal', 'outcome' => 'success', 'reason' => 'terminal_toggled',
               'username' => $user['username'], 'details' => 'terminal row ' . $id]);
        $msg = 'Terminal status updated.';
    }
}

$terminals = db()->query('SELECT * FROM terminals ORDER BY terminal_id')->fetchAll();
layout_header('Terminals', $user);
?>
<section class="card">
  <h1>Registered terminals</h1>
  <?php if ($msg): ?><p class="msg ok"><?= h($msg) ?></p><?php endif; ?>
  <?php if ($err): ?><p class="msg err"><?= h($err) ?></p><?php endif; ?>
  <table>
    <thead><tr><th>Terminal ID</th><th>MAC address</th><th>Assigned printer</th><th>Location</th><th>Status</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($terminals as $t): ?>
      <tr>
        <td><?= h($t['terminal_id']) ?></td>
        <td><?= h($t['mac_address']) ?></td>
        <td><?= h($t['printer_name']) ?></td>
        <td><?= h($t['location']) ?></td>
        <td><?= $t['active'] ? 'Active' : 'Disabled' ?></td>
        <td>
          <form method="post" class="inline">
            <input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>">
            <input type="hidden" name="action" value="toggle">
            <input type="hidden" name="id" value="<?= (int) $t['id'] ?>">
            <button type="submit" class="secondary"><?= $t['active'] ? 'Disable' : 'Enable' ?></button>
          </form>
        </td>
      </tr>
    <?php endforeach; ?>
    <?php if (!$terminals): ?><tr><td colspan="6">No terminals registered yet.</td></tr><?php endif; ?>
    </tbody>
  </table>
</section>
<section class="card">
  <h2>Register a terminal</h2>
  <form method="post" class="grid">
    <input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>">
    <input type="hidden" name="action" value="add">
    <label>Terminal ID (computer name) <input name="terminal_id" required maxlength="64"></label>
    <label>MAC address <input name="mac_address" required placeholder="00:1A:2B:3C:4D:5E"></label>
    <label>Assigned printer <input name="printer_name" required value="Gateway Test Printer"></label>
    <label>Location <input name="location" placeholder="e.g. Billing counter 1"></label>
    <button type="submit">Register</button>
  </form>
</section>
<?php layout_footer();
