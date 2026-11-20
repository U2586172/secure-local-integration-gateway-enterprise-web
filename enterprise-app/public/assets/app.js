// Browser side of the print flow. The page never opens a PDF viewer or a
// print dialog: the document goes straight from the server, through
// memory, to the local gateway.
(function () {
  'use strict';

  const body = document.body;
  const GATEWAY = body.dataset.gateway;
  const CSRF = body.dataset.csrf;
  const statusBox = document.getElementById('status');

  function show(text, kind) {
    statusBox.hidden = false;
    statusBox.className = 'msg ' + (kind || '');
    statusBox.textContent = text;
  }

  // Calls this application's own API (same origin, session cookie, CSRF header).
  async function server(path, data) {
    const res = await fetch(path, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF },
      body: JSON.stringify(data || {}),
    });
    const json = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(json.error || 'server_error_' + res.status);
    return json;
  }

  // Calls the local gateway. No cookies are sent; the token is the only credential.
  async function gateway(path, data) {
    let res;
    try {
      res = await fetch(GATEWAY + path, {
        method: 'POST',
        credentials: 'omit',
        cache: 'no-store',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(data),
      });
    } catch (e) {
      throw new Error('gateway_unreachable');
    }
    const json = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(json.error || 'gateway_error_' + res.status);
    return json;
  }

  async function printInvoice(invoiceId, button) {
    button.disabled = true;
    try {
      show('Identifying this terminal...');
      const t1 = await server('api/terminal-token.php');
      const terminal = await gateway('/v1/terminal-info', { token: t1.token });

      show('Preparing invoice for ' + terminal.terminal_id + '...');
      let job = await server('api/print-job.php', { invoice_id: invoiceId, terminal: terminal });

      show('Sending to printer...');
      const result = await gateway('/v1/print', {
        token: job.token,
        document_name: job.document_name,
        document_base64: job.document_base64,
      });
      job = null; // drop the document from memory as soon as possible
      show('Printed (print job ' + result.job_id + ').', 'ok');
    } catch (e) {
      show('Printing failed: ' + e.message.replace(/_/g, ' ') + '.', 'err');
    } finally {
      button.disabled = false;
    }
  }

  document.querySelectorAll('.print-btn').forEach(function (btn) {
    btn.addEventListener('click', function () {
      printInvoice(parseInt(btn.dataset.invoice, 10), btn);
    });
  });
})();
