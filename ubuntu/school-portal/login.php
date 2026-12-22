<?php
// Greenwood School staff login (lab demo target).
// Behaviour preserved from the original portal: correct credentials succeed,
// anything else returns HTTP 401 so brute-force attempts are visible in logs.
$message = "";
if ($_SERVER["REQUEST_METHOD"] === "POST") {
    $username = $_POST["username"] ?? "";
    $password = $_POST["password"] ?? "";
    if ($username === "admin" && $password === "AirLab@2026") {
        $message = "Authenticated successfully as admin.";
    } else {
        http_response_code(401);
        $message = "Invalid credentials for user: " . htmlspecialchars($username, ENT_QUOTES, "UTF-8");
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Staff Login · Greenwood School</title>
  <link rel="stylesheet" href="/assets/style.css">
</head>
<body>
  <header class="site-header">
  <input type="checkbox" id="nav-toggle" class="nav-toggle" aria-label="Toggle navigation menu">
  <div class="sms-brand"><span class="sms-logo">GS</span><div><strong>Greenwood School</strong><small>School Management System</small></div></div>
  <nav class="main-nav" aria-label="Main navigation">
    <a href="/" class="topnav-link">Home</a>
    <a href="/students.php" class="topnav-link">Students</a>
    <a href="/teachers.php" class="topnav-link">Teachers</a>
    <a href="/classes.php" class="topnav-link">Classes</a>
    <a href="/courses.php" class="topnav-link">Courses</a>
    <a href="/attendance.php" class="topnav-link">Attendance</a>
    <a href="/exams.php" class="topnav-link">Examinations</a>
    <a href="/results.php" class="topnav-link">Results</a>
    <a href="/upload.php" class="topnav-link">Documents</a>
  </nav>
  <div class="header-actions">
    <label for="nav-toggle" class="nav-toggle-btn" aria-label="Toggle navigation menu"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M4 6h16"/><path d="M4 12h16"/><path d="M4 18h16"/></svg></label>
    <a href="/login.php" class="btn btn-login" aria-current="page">Login</a>
  </div>
  <nav class="mobile-nav" aria-label="Mobile navigation">
    <a href="/" class="topnav-link">Home</a>
    <a href="/students.php" class="topnav-link">Students</a>
    <a href="/teachers.php" class="topnav-link">Teachers</a>
    <a href="/classes.php" class="topnav-link">Classes</a>
    <a href="/courses.php" class="topnav-link">Courses</a>
    <a href="/attendance.php" class="topnav-link">Attendance</a>
    <a href="/exams.php" class="topnav-link">Examinations</a>
    <a href="/results.php" class="topnav-link">Results</a>
    <a href="/upload.php" class="topnav-link">Documents</a>
  </nav>
</header>
  <main class="sms-main sms-narrow">
    <div class="card">
      <div class="topbar"></div>
      <section class="body">
        <span class="badge badge-dark">Staff only</span>
        <h2 class="title card-title">Staff Login</h2>
        <p class="subtitle">Sign in to the school admin dashboard. Failed attempts return 401 and are recorded in the Nginx access log for the SOC.</p>
        <?php if ($message !== ""): ?>
          <?php if (strpos($message, "Invalid") !== false): ?>
            <p class="alert alert-error"><strong><?= $message ?></strong></p>
          <?php else: ?>
            <p class="alert alert-success"><strong><?= $message ?></strong></p>
          <?php endif; ?>
        <?php endif; ?>
        <form method="POST" action="/login.php">
          <div class="field">
            <label for="username">Username</label>
            <input id="username" type="text" name="username" autocomplete="username" required>
          </div>
          <div class="field">
            <label for="password">Password</label>
            <input id="password" type="password" name="password" autocomplete="current-password" required>
          </div>
          <button class="btn btn-primary" type="submit">Sign in</button>
        </form>
        <a class="backlink" href="/">&larr; Back to home</a>
      </section>
    </div>
  </main>
  <footer class="sms-footer">Greenwood School · AIR Security Lab · Authorized testing only</footer>
</body>
</html>
