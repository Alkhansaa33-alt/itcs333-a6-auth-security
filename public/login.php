<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
session_start();

header('Cache-Control: no-store');
$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = $_POST['csrf_token'] ?? null;

    if (!is_string($token) || !csrf_validate($token)) {
        http_response_code(403);
        exit('Invalid form token. Please reload the login page.');
    }

    $username = $_POST['username'] ?? '';
    $password = $_POST['password'] ?? '';

    $user = is_string($username) ? user_find(trim($username)) : null;
    $validPassword = is_string($password) && $password !== ''
        && strlen($password) <= 72 && !str_contains($password, "\0");

    if ($user !== null && $validPassword && password_verify($password, $user['password_hash'])) {
        if (!session_regenerate_id(true)) {
            http_response_code(500);
            exit('Unable to start a new session.');
        }

        $_SESSION['user_id'] = (int) $user['id'];
        unset($_SESSION['csrf_token']);

        header('Location: dashboard.php', true, 303);
        exit;
    }

    http_response_code(401);
    $error = 'Invalid username or password.';
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Login</title>
</head>
<body>
  <h1>Login</h1>
  
\\
  <?php if ($error !== ''): ?>
    <p role="alert"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
  <?php endif; ?>

  <form method="post" action="login.php">
    <input type="hidden" name="csrf_token" value="<?= csrf_token() ?>">
    <label>Username <input name="username" autocomplete="username" required></label><br>
    <label>Password <input type="password" name="password" autocomplete="current-password" required></label><br>
    <button type="submit">Login</button>
  </form>
</body>
</html>