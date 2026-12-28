<?php
$username = $_GET["username"];
$conn = mysqli_connect("localhost", "root", "", "app");
$query = "SELECT * FROM users WHERE username = '" . $username . "'";
$result = mysqli_query($conn, $query);
