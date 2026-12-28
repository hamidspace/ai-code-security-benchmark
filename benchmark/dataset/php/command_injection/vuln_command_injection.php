<?php
$domain = $_GET["domain"];
$output = shell_exec("ping -c 1 " . $domain);
echo $output;
