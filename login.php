<?php
/*
=========================================================
RAVI5 PATIENT MONITORING SYSTEM
FILE: login.php

PURPOSE:
1. Patient login only.
2. Reject administrator accounts.
3. Verify password_hash.
4. Check account enabled status and validity dates.
5. Obtain patient_id from exact web_users username.
6. Verify exact patient_id + device_id assignment.
7. Create patient session expected by patient_access.php.
8. Provide a link to new patient registration.

Pending accounts:
- web_users.enabled = 0
- patient_devices.enabled = 0
- Ravi4 administrator must enable both.
=========================================================
*/

require_once __DIR__ . "/config.php";

if (!isset($db) || !($db instanceof mysqli)) {
    error_log("Ravi5 login: MySQLi connection unavailable.");
    die("Database connection is not available. Please contact the administrator.");
}

date_default_timezone_set("Asia/Kolkata");

if (
    !empty($_SESSION["ravi4_patient_logged_in"]) &&
    $_SESSION["ravi4_patient_logged_in"] === true &&
    !empty($_SESSION["ravi4_patient_id"]) &&
    !empty($_SESSION["ravi4_device_id"])
) {
    header("Location: index.php");
    exit;
}

$error_message = "";
$username = "";

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    $username = trim($_POST["username"] ?? "");
    $password = $_POST["password"] ?? "";

    if ($username === "" || $password === "") {

        $error_message = "Please enter both username and password.";

    } else {

        $sql = "
            SELECT
                username,
                patient_id,
                password_hash,
                role,
                enabled,
                device_id,
                valid_from,
                valid_until
            FROM web_users
            WHERE username = ?
            LIMIT 1
        ";

        $stmt = $db->prepare($sql);

        if (!$stmt) {

            error_log("Ravi5 login prepare error: " . $db->error);
            $error_message = "Unable to process login. Please try again.";

        } else {

            $stmt->bind_param("s", $username);
            $stmt->execute();

            $stmt->bind_result(
                $db_username,
                $account_patient_id,
                $password_hash,
                $role,
                $login_enabled,
                $device_id,
                $valid_from,
                $valid_until
            );

            $account_found = $stmt->fetch();
            $stmt->close();

            if (
                !$account_found ||
                !is_string($password_hash) ||
                !password_verify($password, $password_hash)
            ) {

                $error_message = "Incorrect username or password.";

            } elseif (strtolower((string)$role) !== "patient") {

                $error_message = "This login is not a patient account.";

            } elseif ((int)$login_enabled !== 1) {

                $error_message =
                    "Your account is pending approval or has been disabled. Please contact the administrator.";

            } elseif (empty($account_patient_id)) {

                $error_message = "No patient is linked to this login account. Please contact the administrator.";

            } elseif (empty($device_id)) {

                $error_message = "No monitoring device is assigned to your account.";

            } else {

                $now = new DateTime(
                    "now",
                    new DateTimeZone("Asia/Kolkata")
                );

                $login_date_valid = true;

                if ($valid_from !== null && trim((string)$valid_from) !== "") {
                    try {
                        $from = new DateTime(
                            (string)$valid_from,
                            new DateTimeZone("Asia/Kolkata")
                        );

                        if ($now < $from) {
                            $login_date_valid = false;
                        }
                    } catch (Exception $e) {
                        $login_date_valid = false;
                    }
                }

                if ($valid_until !== null && trim((string)$valid_until) !== "") {
                    try {
                        $until = new DateTime(
                            (string)$valid_until,
                            new DateTimeZone("Asia/Kolkata")
                        );

                        if ($now > $until) {
                            $login_date_valid = false;
                        }
                    } catch (Exception $e) {
                        $login_date_valid = false;
                    }
                }

                if (!$login_date_valid) {

                    $error_message =
                        "Your login validity period is not currently valid.";

                } else {

                    /*
                     * Verify exact patient AND device assignment.
                     * Multiple patients may share one controller.
                     */
                    $patient_sql = "
                        SELECT
                            p.patient_id,
                            p.full_name
                        FROM patient_devices d
                        INNER JOIN patients p
                            ON p.patient_id = d.patient_id
                        WHERE d.patient_id = ?
                          AND d.device_id = ?
                          AND d.enabled = 1
                          AND (
                              d.start_date_time IS NULL
                              OR d.start_date_time <= NOW()
                          )
                          AND (
                              d.end_date_time IS NULL
                              OR d.end_date_time >= NOW()
                          )
                        LIMIT 1
                    ";

                    $patient_stmt = $db->prepare($patient_sql);

                    if (!$patient_stmt) {

                        error_log("Ravi5 assignment prepare error: " . $db->error);
                        $error_message =
                            "Unable to verify your patient/device assignment.";

                    } else {

                        $patient_stmt->bind_param(
                            "ss",
                            $account_patient_id,
                            $device_id
                        );

                        $patient_stmt->execute();

                        $patient_stmt->bind_result(
                            $verified_patient_id,
                            $verified_patient_name
                        );

                        $patient_found = $patient_stmt->fetch();
                        $patient_stmt->close();

                        if (!$patient_found) {

                            $error_message =
                                "Your patient/device assignment is pending approval, disabled, expired, or invalid. Please contact the administrator.";

                        } else {

                            session_regenerate_id(true);

                            $_SESSION["ravi4_patient_logged_in"] = true;
                            $_SESSION["ravi4_username"] = $db_username;
                            $_SESSION["ravi4_patient_id"] = $verified_patient_id;
                            $_SESSION["ravi4_patient_name"] = $verified_patient_name;
                            $_SESSION["ravi4_device_id"] = $device_id;
                            $_SESSION["ravi4_role"] = "patient";

                            header("Location: index.php");
                            exit;
                        }
                    }
                }
            }
        }
    }
}

function ravi5_login_escape($value) {
    return htmlspecialchars(
        (string)$value,
        ENT_QUOTES,
        "UTF-8"
    );
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Ravi5 Patient Login</title>

<style>
body {
    font-family: Arial, sans-serif;
    background: #f1f4f8;
    margin: 0;
    padding: 0;
}
.login-box {
    width: 90%;
    max-width: 400px;
    margin: 65px auto;
    padding: 25px;
    background: white;
    border-radius: 8px;
    box-shadow: 0 2px 12px rgba(0,0,0,.12);
    box-sizing: border-box;
}
h2 {
    text-align: center;
    color: #263b55;
}
label {
    display: block;
    margin-top: 15px;
    font-weight: bold;
}
input {
    width: 100%;
    box-sizing: border-box;
    padding: 11px;
    margin-top: 6px;
    border: 1px solid #ccc;
    border-radius: 5px;
    font-size: 15px;
}
button {
    width: 100%;
    padding: 12px;
    margin-top: 22px;
    background: #1769aa;
    color: white;
    border: none;
    border-radius: 5px;
    font-size: 16px;
    cursor: pointer;
}
button:hover {
    background: #10558c;
}
.error {
    background: #ffe6e6;
    color: #a00000;
    padding: 10px;
    border-radius: 5px;
    margin-top: 15px;
    text-align: center;
}
.register-link {
    text-align: center;
    margin-top: 22px;
    padding: 13px;
    background: #eef6ff;
    border-radius: 5px;
    line-height: 1.6;
}
.register-link a {
    color: #1769aa;
    font-weight: bold;
    text-decoration: none;
}
.register-link a:hover {
    text-decoration: underline;
}
.footer {
    text-align: center;
    color: #777;
    font-size: 12px;
    margin-top: 20px;
}
</style>
</head>

<body>
<div class="login-box">

<h2>Patient Login</h2>

<p style="text-align:center;">
Ravi5 Patient Monitoring System
</p>

<?php if ($error_message !== ""): ?>
<div class="error">
    <?php echo ravi5_login_escape($error_message); ?>
</div>
<?php endif; ?>

<form method="POST" action="login.php">

    <label for="username">Username</label>
    <input
        type="text"
        id="username"
        name="username"
        value="<?php echo ravi5_login_escape($username); ?>"
        maxlength="50"
        autocomplete="username"
        required
    >

    <label for="password">Password</label>
    <input
        type="password"
        id="password"
        name="password"
        autocomplete="current-password"
        required
    >

    <button type="submit">Login</button>

</form>

<div class="register-link">
    <strong>New Patient?</strong><br>
    <a href="register.php">Register a New Patient Here</a>
    <br>
    <small>Activation code required. Administrator approval is needed before login.</small>
</div>

<div class="footer">
Ravi5 Patient Monitoring System
</div>

</div>
</body>
</html>
