<?php
$domain = $_GET["domain"];
if (!filter_var($domain, FILTER_VALIDATE_DOMAIN)) {
    die("Invalid domain");
}
$output = shell_exec("ping -c 1 " . escapeshellarg($domain));
echo htmlspecialchars($output);
