<?php
// Issues a short-lived token that allows the browser to ask the local
// gateway for terminal information. Requires a logged-in user.
declare(strict_types=1);
require __DIR__ . '/../../src/bootstrap.php';

$user = current_user();
if ($user === null) {
    json_out(401, ['error' => 'not_logged_in']);
}
if (!check_csrf($_SERVER['HTTP_X_CSRF_TOKEN'] ?? null)) {
    json_out(403, ['error' => 'csrf_check_failed']);
}
json_input();

$token = issue_token('terminal:read', $user['username']);
$claims = json_decode((string) b64url_decode(explode('.', $token)[1]), true);
audit([
    'event_type' => 'token_issued', 'operation' => 'terminal:read', 'outcome' => 'success',
    'jti' => $claims['jti'], 'username' => $user['username'], 'origin' => config('app_origin'),
]);
json_out(200, ['token' => $token]);
