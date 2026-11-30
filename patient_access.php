<?php
/*
=========================================================
RAVI5 PATIENT MONITORING SYSTEM
File: patient_access.php

PURPOSE:
1. Verify that the patient is logged in.
2. Verify the patient's current web_users account.
3. Confirm that the account is enabled and within its
   validity dates.
4. Verify the exact patient_id + device_id assignment.
5. Confirm that the device assignment is enabled and
   within its validity dates.
6. Stop access if the Ravi4 administrator disables either
   the patient login account or device assignment.

IMPORTANT:
RAVI5 ONLY.
Do not change Ravi4 files.
=========================================================
*/

// -------------------------------------------------------
// 1. LOAD RAVI5 CONFIGURATION AND SESSION
// -------------------------------------------------------

require_once __DIR__ . "/config.php";

date_default_timezone_set("Asia/Kolkata");

$timezone = new DateTimeZone("Asia/Kolkata");
$now = new DateTimeImmutable("now", $timezone);


// -------------------------------------------------------
// 2. FUNCTION TO STOP PATIENT ACCESS
// -------------------------------------------------------

if (!function_exists("ravi5_stop_patient_access")) {

    function ravi5_stop_patient_access($reason)
    {
        error_log("Ravi5 patient access stopped: " . $reason);

        // Clear all session information.
        $_SESSION = [];

        // Destroy the current PHP session.
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_destroy();
        }

        // Return the patient to the login page.
        header("Location: login.php?error=" . urlencode($reason));
        exit;
    }
}


// -------------------------------------------------------
// 3. CHECK PATIENT LOGIN SESSION
// -------------------------------------------------------

if (
    !isset($_SESSION["ravi4_patient_logged_in"]) ||
    $_SESSION["ravi4_patient_logged_in"] !== true ||
    empty($_SESSION["ravi4_username"]) ||
    empty($_SESSION["ravi4_patient_id"]) ||
    empty($_SESSION["ravi4_device_id"])
) {
    ravi5_stop_patient_access("login");
}


// -------------------------------------------------------
// 4. GET EXACT PATIENT INFORMATION FROM SESSION
// -------------------------------------------------------

$username   = trim((string)$_SESSION["ravi4_username"]);
$patient_id = trim((string)$_SESSION["ravi4_patient_id"]);
$device_id  = trim((string)$_SESSION["ravi4_device_id"]);


// -------------------------------------------------------
// 5. VERIFY DATABASE CONNECTION
// -------------------------------------------------------

if (!isset($db) || !($db instanceof mysqli)) {

    error_log("Ravi5 patient_access: Database connection unavailable.");

    die("Database connection is unavailable.");
}


// -------------------------------------------------------
// 6. RECHECK PATIENT LOGIN ACCOUNT IN web_users
//
// This is important.
//
// If Ravi4 administrator disables the patient's account,
// Ravi5 will stop access on the next protected page request.
//
// We check the exact:
// username + patient_id + device_id
// -------------------------------------------------------

$sql = "
    SELECT
        w.enabled,
        w.valid_from,
        w.valid_until,
        p.full_name
    FROM web_users w
    INNER JOIN patients p
        ON p.patient_id = w.patient_id
    WHERE w.username = ?
      AND w.patient_id = ?
      AND w.device_id = ?
      AND w.role = 'patient'
    LIMIT 1
";

$stmt = $db->prepare($sql);

if (!$stmt) {

    error_log(
        "Ravi5 web_users prepare error: " . $db->error
    );

    die("Unable to verify patient login account.");
}

$stmt->bind_param(
    "sss",
    $username,
    $patient_id,
    $device_id
);

if (!$stmt->execute()) {

    error_log(
        "Ravi5 web_users execute error: " . $stmt->error
    );

    $stmt->close();

    die("Unable to verify patient login account.");
}

$stmt->bind_result(
    $accountEnabled,
    $accountValidFrom,
    $accountValidUntil,
    $databasePatientName
);

$accountFound = $stmt->fetch();

$stmt->close();


// -------------------------------------------------------
// 7. STOP IF PATIENT ACCOUNT DOES NOT EXIST
// -------------------------------------------------------

if (!$accountFound) {

    ravi5_stop_patient_access("account");
}


// -------------------------------------------------------
// 8. CHECK PATIENT LOGIN ACCOUNT ENABLED STATUS
// -------------------------------------------------------

if ((int)$accountEnabled !== 1) {

    ravi5_stop_patient_access("disabled");
}


// -------------------------------------------------------
// 9. CHECK PATIENT LOGIN ACCOUNT VALIDITY DATES
// -------------------------------------------------------

try {

    if (!empty($accountValidFrom)) {

        $validFrom = new DateTimeImmutable(
            $accountValidFrom,
            $timezone
        );

        if ($now < $validFrom) {

            ravi5_stop_patient_access("notstarted");
        }
    }

    if (!empty($accountValidUntil)) {

        $validUntil = new DateTimeImmutable(
            $accountValidUntil,
            $timezone
        );

        if ($now > $validUntil) {

            ravi5_stop_patient_access("expired");
        }
    }

} catch (Throwable $e) {

    error_log(
        "Ravi5 account date error: " . $e->getMessage()
    );

    die("Unable to verify patient account validity dates.");
}


// -------------------------------------------------------
// 10. VERIFY EXACT PATIENT + DEVICE ASSIGNMENT
//
// Multiple patients may share one controller.
//
// Therefore, BOTH patient_id and device_id are checked.
// -------------------------------------------------------

$sql = "
    SELECT
        enabled,
        start_date_time,
        end_date_time
    FROM patient_devices
    WHERE patient_id = ?
      AND device_id = ?
    LIMIT 1
";

$stmt = $db->prepare($sql);

if (!$stmt) {

    error_log(
        "Ravi5 patient_devices prepare error: " . $db->error
    );

    die("Unable to verify patient device assignment.");
}

$stmt->bind_param(
    "ss",
    $patient_id,
    $device_id
);

if (!$stmt->execute()) {

    error_log(
        "Ravi5 patient_devices execute error: " . $stmt->error
    );

    $stmt->close();

    die("Unable to verify patient device assignment.");
}

$stmt->bind_result(
    $assignmentEnabled,
    $assignmentStart,
    $assignmentEnd
);

$assignmentFound = $stmt->fetch();

$stmt->close();


// -------------------------------------------------------
// 11. STOP IF PATIENT-DEVICE ASSIGNMENT DOES NOT EXIST
// -------------------------------------------------------

if (!$assignmentFound) {

    ravi5_stop_patient_access("assignment");
}


// -------------------------------------------------------
// 12. CHECK DEVICE ASSIGNMENT ENABLED STATUS
// -------------------------------------------------------

if ((int)$assignmentEnabled !== 1) {

    ravi5_stop_patient_access("disabled");
}


// -------------------------------------------------------
// 13. CHECK DEVICE ASSIGNMENT START AND END DATES
// -------------------------------------------------------

try {

    if (!empty($assignmentStart)) {

        $assignmentValidFrom = new DateTimeImmutable(
            $assignmentStart,
            $timezone
        );

        if ($now < $assignmentValidFrom) {

            ravi5_stop_patient_access("notstarted");
        }
    }

    if (!empty($assignmentEnd)) {

        $assignmentValidUntil = new DateTimeImmutable(
            $assignmentEnd,
            $timezone
        );

        if ($now > $assignmentValidUntil) {

            ravi5_stop_patient_access("expired");
        }
    }

} catch (Throwable $e) {

    error_log(
        "Ravi5 assignment date error: " . $e->getMessage()
    );

    die("Unable to verify device assignment validity dates.");
}


// -------------------------------------------------------
// 14. PATIENT ACCESS APPROVED
// -------------------------------------------------------

// Refresh the patient name from the database.
// This ensures that Ravi5 uses the current patient name.

$patient_name = trim((string)$databasePatientName);

$_SESSION["ravi4_patient_name"] = $patient_name;


// -------------------------------------------------------
// 15. VARIABLES AVAILABLE TO RAVI5 PAGES
// -------------------------------------------------------

// $username
// $patient_id
// $patient_name
// $device_id
//
// Access is permitted only when:
// 1. Patient login account is enabled.
// 2. Patient login validity dates are valid.
// 3. Exact patient-device assignment exists.
// 4. Device assignment is enabled.
// 5. Assignment validity dates are valid.

?>
