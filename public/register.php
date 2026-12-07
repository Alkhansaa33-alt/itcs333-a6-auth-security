<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
session_start();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = $_POST['csrf_token'] ?? null;

    if (!is_string($token) || !csrf_validate($token)) {
        http_response_code(403);
        exit('Invalid form token. Please reload the registration page.');
    }

    $username = $_POST['username'] ?? '';
    $password = $_POST['password'] ?? '';

    if (!is_string($username) || trim($username) === '' || !is_string($password) || $password === '') {
        http_response_code(422);
        exit('Please enter a username and password.');
    }

    $username = trim($username);

    if (strlen($password) > 72 || str_contains($password, "\0")) {
        http_response_code(422);
        exit('Please choose a different password of up to 72 bytes.');
    }

    if (!user_create($username, $password)) {
        http_response_code(409);
        exit('Unable to register that username.');
    }

    header('Location: login.php', true, 303);
    exit;
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Register</title>
</head>
<body>
  <h1>Register</h1>
  <form method="post" action="register.php">
    <input type="hidden" name="csrf_token" value="<?= csrf_token() ?>">
    <label>Username <input name="username" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Register</button>
  </form>
</body>
</html>