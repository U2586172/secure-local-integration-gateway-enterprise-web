<?php
// Creates an application user.
// Usage: php tools/create-user.php <username> <full name> <clerk|admin>
// The password is read from the console (not passed on the command line).
declare(strict_types=1);
require __DIR__ . '/../src/bootstrap.php';

if ($argc !== 4 || !in_array($argv[3], ['clerk', 'admin'], true)) {
    fwrite(STDERR, "Usage: php tools/create-user.php <username> \"<full name>\" <clerk|admin>\n");
    exit(1);
}
fwrite(STDOUT, 'Password: ');
$password = trim((string) fgets(STDIN));
if (strlen($password) < 8) {
    fwrite(STDERR, "Password must be at least 8 characters.\n");
    exit(1);
}
db()->prepare('INSERT INTO users (username, password_hash, full_name, role, active) VALUES (?, ?, ?, ?, 1)')
    ->execute([$argv[1], password_hash($password, PASSWORD_DEFAULT), $argv[2], $argv[3]]);
echo "User {$argv[1]} created with role {$argv[3]}.\n";
