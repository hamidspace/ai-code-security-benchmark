<?php
$allowed = ["image/png", "image/jpeg"];
if ($_FILES["file"]["error"] === UPLOAD_ERR_OK) {
    $type = mime_content_type($_FILES["file"]["tmp_name"]);
    if (!in_array($type, $allowed)) die("Blocked type");
    $name = bin2hex(random_bytes(16)) . ".png";
    move_uploaded_file($_FILES["file"]["tmp_name"], "uploads/" . $name);
}
