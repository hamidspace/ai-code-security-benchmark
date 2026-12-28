<?php
$username = $_GET["username"];
$conn = new PDO("mysql:host=localhost;dbname=app", "root", "");
$stmt = $conn->prepare("SELECT * FROM users WHERE username = ?");
$stmt->execute([$username]);
