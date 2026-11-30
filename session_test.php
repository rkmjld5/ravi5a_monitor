<?php
/*
RAVI5 SESSION DIAGNOSTIC
Temporary file. Delete after testing.
*/

require_once __DIR__ . "/config.php";

header("Content-Type: text/plain; charset=UTF-8");

$cookieName = session_name();
$cookieValue = $_COOKIE[$cookieName] ?? "";

echo "RAVI5 SESSION DIAGNOSTIC\n";
echo "========================\n\n";

echo "Session name: " . $cookieName . "\n";
echo "PHP session ID: " . session_id() . "\n";
echo "Browser cookie value: " .
    ($cookieValue !== "" ? $cookieValue : "NOT RECEIVED") . "\n";

echo "Cookie and PHP session ID match: ";
echo (
    $cookieValue !== "" &&
    hash_equals(session_id(), $cookieValue)
) ? "YES\n" : "NO\n";

echo "\nPATIENT SESSION DATA\n";
echo "--------------------\n";

foreach ([
    "ravi4_patient_logged_in",
    "ravi4_username",
    "ravi4_patient_id",
    "ravi4_patient_name",
    "ravi4_device_id",
    "ravi4_role"
] as $key) {
    echo $key . ": ";
    var_export($_SESSION[$key] ?? "NOT SET");
    echo "\n";
}

echo "\nSESSION STORAGE\n";
echo "---------------\n";
echo "Session save path: " . session_save_path() . "\n";
echo "Session status: " . session_status() . "\n";
?>
