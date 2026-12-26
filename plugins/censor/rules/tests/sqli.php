<?php
// Test fixture for rule: sqli-string-interpolation  (NOT production code)

// ruleid: sqli-string-interpolation, php-taint-sql-query
$conn->query("SELECT * FROM users WHERE name = '" . $_POST['name'] . "'");

// ruleid: sqli-string-interpolation, php-taint-sql-query
mysqli_query($link, "SELECT * FROM t WHERE id = " . $_GET['id']);

// ruleid: sqli-string-interpolation, php-taint-sql-query
sqlsrv_query($conn, "SELECT * FROM t WHERE id = " . $_POST['id'], array());

// ok: sqli-string-interpolation, php-taint-sql-query
sqlsrv_query($conn, "SELECT * FROM t WHERE id = ?", array($_POST['id']));

// ruleid: sqli-string-interpolation
$sql = "SELECT * FROM t WHERE id = {$_REQUEST['id']}";

// ruleid: sqli-string-interpolation
$query = "SELECT * FROM sessions WHERE tok = '" . $_COOKIE['tok'] . "'";

// ok: sqli-string-interpolation
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");

// ok: sqli-string-interpolation
$stmt->execute([$_GET['id']]);

// ok: sqli-string-interpolation
$rows = $db->query("SELECT * FROM settings WHERE active = 1");

// An ordinary array is not request data.
// ok: sqli-string-interpolation, php-taint-sql-query
$conn->query("SELECT * FROM t WHERE id = " . $row['id']);
// ok: sqli-string-interpolation, php-taint-sql-query
mysqli_query($link, "SELECT * FROM t WHERE id = " . $ROW['id']);
// ok: sqli-string-interpolation, php-taint-sql-query
sqlsrv_query($conn, "SELECT * FROM t WHERE id = " . $_row['id'], array());
// ok: sqli-string-interpolation
$sql = "SELECT * FROM t WHERE id = {$row['id']}";
// ok: sqli-string-interpolation
$query = "SELECT * FROM t WHERE id = " . $_ROW['id'];
