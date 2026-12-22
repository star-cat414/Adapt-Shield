<?php $_SERVER["SCRIPT_NAME"] = "/attendance.php"; ?>
<?php
// Greenwood School module pages (Students / Teachers / Classes / Courses /
// Attendance / Examinations / Results). Static demo data; search parameters
// are echoed back escaped, exactly like a real school system would reflect
// a query -- which is what makes XSS/SQLi probes visible in the logs.
$pages = [
    "students.php"   => ["Students", "Enrollment records", [["S-1001", "Aisha Khan", "Grade 9-A", "Active"], ["S-1002", "Daniel Otieno", "Grade 10-B", "Active"], ["S-1003", "Priya Nair", "Grade 8-C", "Active"]]],
    "teachers.php"   => ["Teachers", "Faculty directory", [["T-201", "Ms. Sarah Johnson", "Mathematics", "Head of Dept"], ["T-202", "Mr. David Mwangi", "Science", "Teacher"], ["T-203", "Mrs. Grace Achieng", "English", "Teacher"]]],
    "classes.php"    => ["Classes", "Class schedules", [["9-A", "Room 12", "08:00–13:30", "Main block"], ["10-B", "Room 7", "08:00–13:30", "Science wing"], ["8-C", "Room 3", "08:00–13:30", "Main block"]]],
    "courses.php"    => ["Courses", "Course catalog", [["MATH-101", "Algebra I", "Grade 9", "Semester 1"], ["SCI-210", "Integrated Science", "Grade 10", "Semester 1"], ["ENG-110", "English Literature", "Grade 8", "Full year"]]],
    "attendance.php" => ["Attendance", "Daily attendance", [["9-A", "32 present", "2 absent", "Recorded 08:05"], ["10-B", "30 present", "1 absent", "Recorded 08:07"], ["8-C", "33 present", "0 absent", "Recorded 08:06"]]],
    "exams.php"      => ["Examinations", "Exam schedule", [["MATH-101", "Algebra midterm", "Fri 09:00", "Hall A"], ["SCI-210", "Science practical", "Mon 10:00", "Lab 2"], ["ENG-110", "Essay paper", "Wed 09:00", "Room 12"]]],
    "results.php"    => ["Results", "Published grades", [["S-1001", "Mathematics", "A", "87%"], ["S-1002", "Science", "B+", "81%"], ["S-1003", "English", "A-", "89%"]]],
];
$script = basename($_SERVER["SCRIPT_NAME"] ?? "");
[$title, $subtitle, $rows] = $pages[$script] ?? ["Home", "", []];
$q = htmlspecialchars($_GET["q"] ?? "", ENT_QUOTES, "UTF-8");
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title><?= htmlspecialchars($title, ENT_QUOTES, "UTF-8") ?> · Greenwood School</title>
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
    <a href="/attendance.php" class="topnav-link active" aria-current="page">Attendance</a>
    <a href="/exams.php" class="topnav-link">Examinations</a>
    <a href="/results.php" class="topnav-link">Results</a>
    <a href="/upload.php" class="topnav-link">Documents</a>
  </nav>
  <div class="header-actions">
    <label for="nav-toggle" class="nav-toggle-btn" aria-label="Toggle navigation menu"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M4 6h16"/><path d="M4 12h16"/><path d="M4 18h16"/></svg></label>
    <a href="/login.php" class="btn btn-login">Login</a>
  </div>
  <nav class="mobile-nav" aria-label="Mobile navigation">
    <a href="/" class="topnav-link">Home</a>
    <a href="/students.php" class="topnav-link">Students</a>
    <a href="/teachers.php" class="topnav-link">Teachers</a>
    <a href="/classes.php" class="topnav-link">Classes</a>
    <a href="/courses.php" class="topnav-link">Courses</a>
    <a href="/attendance.php" class="topnav-link active">Attendance</a>
    <a href="/exams.php" class="topnav-link">Examinations</a>
    <a href="/results.php" class="topnav-link">Results</a>
    <a href="/upload.php" class="topnav-link">Documents</a>
  </nav>
</header>
  <main class="sms-main">
    <h1><?= htmlspecialchars($title, ENT_QUOTES, "UTF-8") ?></h1>
    <p class="subtitle"><?= htmlspecialchars($subtitle, ENT_QUOTES, "UTF-8") ?></p>
    <p class="record-count"><?= count($rows) ?> record<?= count($rows) === 1 ? "" : "s" ?> listed</p>
    <form method="get" class="sms-search">
      <input type="text" name="q" placeholder="Search records…" value="<?= $q ?>">
      <button class="btn btn-primary" type="submit">Search</button>
    </form>
    <?php if ($q !== ""): ?><p class="note">Showing results for “<?= $q ?>”</p><?php endif; ?>
    <div class="sms-table-wrap">
      <table class="sms-table">
        <thead><tr><th>Code</th><th>Name</th><th>Detail</th><th>Status</th></tr></thead>
        <tbody>
        <?php foreach ($rows as $row): ?>
          <tr><?php foreach ($row as $cell): $value = (string) $cell; ?><td><?= $value === "Active" ? '<span class="status status-ok">Active</span>' : htmlspecialchars($value, ENT_QUOTES, "UTF-8") ?></td><?php endforeach; ?></tr>
        <?php endforeach; ?>
        </tbody>
      </table>
    </div>
  </main>
  <footer class="sms-footer">Greenwood School · AIR Security Lab · Monitored target</footer>
</body>
</html>
