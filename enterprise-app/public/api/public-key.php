<?php
// Publishes the token-signing PUBLIC key and its fingerprint, so that the
// gateway installer can download it. The private key is never exposed.
declare(strict_types=1);
require __DIR__ . '/../../src/bootstrap.php';

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
    json_out(405, ['error' => 'method_not_allowed']);
}
$pem = file_get_contents(config('public_key_file'));
if ($pem === false) {
    json_out(500, ['error' => 'public_key_unavailable']);
}
json_out(200, [
    'public_key_pem'     => $pem,
    'fingerprint_sha256' => key_fingerprint($pem),
    'algorithm'          => 'ES256',
]);
