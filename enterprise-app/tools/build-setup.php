<?php
// Builds the single-file installer: dist/enterprise-app-setup.php
// Usage (developer only): php tools/build-setup.php
//
// The installer is installer/setup-template.php with every application
// file appended after __halt_compiler() as base64 in a JSON document.
declare(strict_types=1);

$root = realpath(__DIR__ . '/..');
$exclude = [
    '#^installer/#', '#^dist/#', '#^config\.php$#', '#^keys/.*\.pem$#',
    '#^schema\.sqlite\.sql$#', '#^tools/build-setup\.php$#', '#^\.gitignore$#',
];

$files = [];
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS));
foreach ($it as $file) {
    $rel = str_replace('\\', '/', substr($file->getPathname(), strlen($root) + 1));
    foreach ($exclude as $re) {
        if (preg_match($re, $rel)) {
            continue 2;
        }
    }
    $files[$rel] = base64_encode(file_get_contents($file->getPathname()));
}
ksort($files);

$template = file_get_contents("$root/installer/setup-template.php");
if (!str_ends_with(rtrim($template), '__halt_compiler();')) {
    fwrite(STDERR, "Template must end with __halt_compiler();\n");
    exit(1);
}
$payload = json_encode(['version' => gmdate('Y-m-d'), 'files' => $files], JSON_UNESCAPED_SLASHES);

@mkdir("$root/dist", 0755, true);
$out = "$root/dist/enterprise-app-setup.php";
file_put_contents($out, rtrim($template) . "\n" . $payload);
printf("Built %s: %d files, %.0f KB\n", $out, count($files), filesize($out) / 1024);
