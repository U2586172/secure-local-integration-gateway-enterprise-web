<?php
declare(strict_types=1);

function layout_header(string $title, ?array $user, array $bodyData = []): void
{
    page_headers();
    $attrs = '';
    foreach ($bodyData as $k => $v) {
        $attrs .= ' data-' . h($k) . '="' . h($v) . '"';
    }
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        . '<meta name="viewport" content="width=device-width, initial-scale=1">'
        . '<title>' . h($title) . ' - Enterprise Application</title>'
        . '<link rel="stylesheet" href="assets/style.css"></head><body' . $attrs . '>';
    echo '<header class="top"><div class="brand">Enterprise Application <span>prototype</span></div>';
    if ($user) {
        echo '<nav><a href="index.php">Invoices</a>';
        if ($user['role'] === 'admin') {
            echo '<a href="terminals.php">Terminals</a><a href="audit.php">Audit log</a>';
        }
        echo '<span class="who">' . h($user['full_name']) . '</span><a href="logout.php">Sign out</a></nav>';
    }
    echo '</header><main>';
}

function layout_footer(): void
{
    echo '</main><footer>Synthetic data only. Prototype for MSc research.</footer></body></html>';
}
