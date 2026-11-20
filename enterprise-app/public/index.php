<?php
declare(strict_types=1);
require __DIR__ . '/../src/bootstrap.php';
require __DIR__ . '/../src/layout.php';

$user = require_login();
$invoices = db()->query('SELECT * FROM invoices ORDER BY issued_on DESC, id DESC')->fetchAll();

layout_header('Invoices', $user, [
    'gateway' => config('gateway_url'),
    'csrf'    => csrf_token(),
]);
?>
<section class="card">
  <h1>Invoices</h1>
  <p class="hint">Invoices print directly on the printer assigned to this terminal. No print dialog or download is involved.</p>
  <div id="status" class="msg" role="status" aria-live="polite" hidden></div>
  <table>
    <thead><tr><th>Invoice</th><th>Customer</th><th>Description</th><th class="num">Amount</th><th>Date</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($invoices as $inv): ?>
      <tr>
        <td><?= h($inv['invoice_no']) ?></td>
        <td><?= h($inv['customer_name']) ?></td>
        <td><?= h($inv['description']) ?></td>
        <td class="num"><?= h($inv['currency'] . ' ' . number_format((float) $inv['amount'], 2)) ?></td>
        <td><?= h($inv['issued_on']) ?></td>
        <td><button type="button" class="print-btn" data-invoice="<?= (int) $inv['id'] ?>">Print</button></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</section>
<script src="assets/app.js"></script>
<?php layout_footer();
