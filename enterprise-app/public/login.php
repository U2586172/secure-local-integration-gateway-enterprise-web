<?php
declare(strict_types=1);
require __DIR__ . '/../src/bootstrap.php';
require __DIR__ . '/../src/layout.php';

start_session();
$error = '';
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    if (!check_csrf($_POST['csrf'] ?? null)) {
        $error = 'Your session expired. Please try again.';
    } else {
        $stmt = db()->prepare('SELECT * FROM users WHERE username = ? AND active = 1');
        $stmt->execute([trim((string) ($_POST['username'] ?? ''))]);
        $u = $stmt->fetch();
        if ($u && password_verify((string) ($_POST['password'] ?? ''), $u['password_hash'])) {
            session_regenerate_id(true);
            $_SESSION['user'] = ['username' => $u['username'], 'full_name' => $u['full_name'], 'role' => $u['role']];
            unset($_SESSION['csrf']);
            header('Location: index.php');
            exit;
        }
        $error = 'Incorrect user name or password.';
    }
}

layout_header('Sign in', null);
?>
<section class="card narrow">
  <h1>Sign in</h1>
  <?php if ($error): ?><p class="msg err"><?= h($error) ?></p><?php endif; ?>
  <form method="post" autocomplete="off">
    <input type="hidden" name="csrf" value="<?= h(csrf_token()) ?>">
    <label>User name <input name="username" required></label>
    <label>Password <input name="password" type="password" required></label>
    <button type="submit">Sign in</button>
  </form>
</section>
<?php layout_footer();
