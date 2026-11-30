<?php
/*
=========================================================
RAVI5 PATIENT MONITORING SYSTEM
FILE: register.php

PURPOSE:
1. Allow consumers to register themselves.
2. Verify a single-use controller activation code.
3. Create a new patient ID.
4. Create patient record.
5. Create disabled patient/device assignment.
6. Create disabled patient login account.
7. Consume activation code only after successful registration.

APPROVAL:
Ravi4 administrator must enable BOTH:
- web_users.enabled
- patient_devices.enabled

Only then can the patient log in.

Uses existing Ravi5 tables:
patients
patient_devices
web_users

New table:
controller_activation_codes
=========================================================
*/

require_once __DIR__ . "/config.php";

date_default_timezone_set("Asia/Kolkata");

if (!isset($db) || !($db instanceof mysqli)) {
    http_response_code(500);
    exit("Database connection is not available.");
}

function h($value) {
    return htmlspecialchars((string)$value, ENT_QUOTES, "UTF-8");
}

if (empty($_SESSION["ravi5_register_csrf"])) {
    $_SESSION["ravi5_register_csrf"] = bin2hex(random_bytes(32));
}

$error = "";
$success = false;

$fullName = "";
$age = "";
$bloodGroup = "";
$gender = "";
$contact = "";
$email = "";
$username = "";

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    $csrf = (string)($_POST["csrf"] ?? "");

    $activationCode = strtoupper(trim((string)($_POST["activation_code"] ?? "")));
    $fullName = trim((string)($_POST["full_name"] ?? ""));
    $age = trim((string)($_POST["age"] ?? ""));
    $bloodGroup = trim((string)($_POST["blood_group"] ?? ""));
    $gender = trim((string)($_POST["gender"] ?? ""));
    $contact = trim((string)($_POST["contact"] ?? ""));
    $email = trim((string)($_POST["email"] ?? ""));
    $username = trim((string)($_POST["username"] ?? ""));
    $password = (string)($_POST["password"] ?? "");
    $confirmPassword = (string)($_POST["confirm_password"] ?? "");

    if (!hash_equals($_SESSION["ravi5_register_csrf"], $csrf)) {
        $error = "Invalid form request. Please reload the page.";

    } elseif ($activationCode === "") {
        $error = "Please enter your activation code.";

    } elseif (!preg_match('/^R5-[A-F0-9]{24}$/', $activationCode)) {
        $error = "The activation code format is invalid.";

    } elseif ($fullName === "" || strlen($fullName) > 100) {
        $error = "Please enter your full name (maximum 100 characters).";

    } elseif ($age !== "" && (!ctype_digit($age) || (int)$age > 120)) {
        $error = "Please enter a valid age between 0 and 120.";

    } elseif (strlen($bloodGroup) > 5) {
        $error = "Blood group must not exceed 5 characters.";

    } elseif (strlen($gender) > 20) {
        $error = "Please enter a valid gender.";

    } elseif (strlen($contact) > 150) {
        $error = "Contact details must not exceed 150 characters.";

    } elseif (strlen($email) > 150 ||
              ($email !== "" && !filter_var($email, FILTER_VALIDATE_EMAIL))) {
        $error = "Please enter a valid email address.";

    } elseif (
        $username === "" ||
        strlen($username) > 50 ||
        !preg_match('/^[A-Za-z0-9_.-]+$/', $username)
    ) {
        $error = "Username must contain only letters, numbers, dot, underscore or hyphen (maximum 50 characters).";

    } elseif (strlen($password) < 8) {
        $error = "Password must contain at least 8 characters.";

    } elseif ($password !== $confirmPassword) {
        $error = "The two passwords do not match.";

    } else {

        $codeHash = hash("sha256", $activationCode);

        try {
            /*
             * Start transaction.
             * Lock activation code so two registrations cannot
             * consume the same single-use code simultaneously.
             */
            $db->begin_transaction();

            $stmt = $db->prepare("
                SELECT
                    id,
                    device_id,
                    max_uses,
                    used_count,
                    enabled,
                    expires_at
                FROM controller_activation_codes
                WHERE activation_code_hash = ?
                LIMIT 1
                FOR UPDATE
            ");

            if (!$stmt) {
                throw new Exception("Activation-code query could not be prepared.");
            }

            $stmt->bind_param("s", $codeHash);
            $stmt->execute();

            $stmt->bind_result(
                $activationId,
                $deviceId,
                $maxUses,
                $usedCount,
                $codeEnabled,
                $expiresAt
            );

            $codeFound = $stmt->fetch();
            $stmt->close();

            if (!$codeFound) {
                throw new Exception("Invalid activation code.");

            } elseif ((int)$codeEnabled !== 1) {
                throw new Exception("This activation code has already been used or disabled.");

            } elseif ((int)$usedCount >= (int)$maxUses) {
                throw new Exception("This activation code has already been used.");

            } elseif (
                $expiresAt !== null &&
                strtotime((string)$expiresAt) < time()
            ) {
                throw new Exception("This activation code has expired.");
            }

            /*
             * Check whether username already exists.
             * The web_users table supplied does not show a
             * UNIQUE constraint on username, so check explicitly.
             */
            $check = $db->prepare("
                SELECT id FROM web_users
                WHERE username = ?
                LIMIT 1
            ");

            if (!$check) {
                throw new Exception("Could not check username.");
            }

            $check->bind_param("s", $username);
            $check->execute();
            $check->store_result();

            $usernameExists = ($check->num_rows > 0);
            $check->close();

            if ($usernameExists) {
                throw new Exception("This username is already in use. Please choose another.");

            }

            /*
             * Generate a unique patient ID.
             * Example: P-A1B2C3D4E5
             */
            $patientId = "";

            for ($attempt = 0; $attempt < 5; $attempt++) {

                $candidate = "P-" . strtoupper(bin2hex(random_bytes(5)));

                $checkPatient = $db->prepare("
                    SELECT patient_id FROM patients
                    WHERE patient_id = ?
                    LIMIT 1
                ");

                if (!$checkPatient) {
                    throw new Exception("Could not generate patient ID.");
                }

                $checkPatient->bind_param("s", $candidate);
                $checkPatient->execute();
                $checkPatient->store_result();

                $exists = ($checkPatient->num_rows > 0);
                $checkPatient->close();

                if (!$exists) {
                    $patientId = $candidate;
                    break;
                }
            }

            if ($patientId === "") {
                throw new Exception("Could not create a unique patient ID. Please try again.");
            }

            /*
             * 1. Insert patient record.
             */
            $patientAge = ($age === "") ? null : (int)$age;
            $patientBlood = ($bloodGroup === "") ? null : $bloodGroup;
            $patientGender = ($gender === "") ? null : $gender;
            $patientContact = ($contact === "") ? null : $contact;
            $patientEmail = ($email === "") ? null : $email;

            $stmt = $db->prepare("
                INSERT INTO patients
                    (patient_id, full_name, age, blood_group,
                     gender, contact, email)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ");

            if (!$stmt) {
                throw new Exception("Could not prepare patient record.");
            }

            $stmt->bind_param(
                "ssissss",
                $patientId,
                $fullName,
                $patientAge,
                $patientBlood,
                $patientGender,
                $patientContact,
                $patientEmail
            );

            if (!$stmt->execute()) {
                throw new Exception("Could not save patient record.");
            }

            $stmt->close();

            /*
             * 2. Create disabled device assignment.
             * Ravi4 administrator must enable it.
             */
            $assignmentEnabled = 0;
            $description = "Patient self-registration - pending approval";

            $stmt = $db->prepare("
                INSERT INTO patient_devices
                    (device_id, patient_id, description, enabled)
                VALUES (?, ?, ?, ?)
            ");

            if (!$stmt) {
                throw new Exception("Could not prepare device assignment.");
            }

            $stmt->bind_param(
                "sssi",
                $deviceId,
                $patientId,
                $description,
                $assignmentEnabled
            );

            if (!$stmt->execute()) {
                throw new Exception("Could not create device assignment.");
            }

            $stmt->close();

            /*
             * 3. Create disabled patient login.
             */
            $passwordHash = password_hash($password, PASSWORD_DEFAULT);
            $role = "patient";
            $loginEnabled = 0;

            $stmt = $db->prepare("
                INSERT INTO web_users
                    (username, patient_id, password_hash, role,
                     enabled, device_id, valid_from, valid_until)
                VALUES (?, ?, ?, ?, ?, ?, NULL, NULL)
            ");

            if (!$stmt) {
                throw new Exception("Could not prepare patient login.");
            }

            $stmt->bind_param(
                "ssssis",
                $username,
                $patientId,
                $passwordHash,
                $role,
                $loginEnabled,
                $deviceId
            );

            if (!$stmt->execute()) {
                throw new Exception("Could not create patient login.");
            }

            $stmt->close();

            /*
             * 4. Consume activation code.
             * It is single-use, so disable it after registration.
             */
            $newUsedCount = (int)$usedCount + 1;
            $disableCode = 0;

            $stmt = $db->prepare("
                UPDATE controller_activation_codes
                SET used_count = ?, enabled = ?
                WHERE id = ?
            ");

            if (!$stmt) {
                throw new Exception("Could not update activation code.");
            }

            $stmt->bind_param(
                "iii",
                $newUsedCount,
                $disableCode,
                $activationId
            );

            if (!$stmt->execute()) {
                throw new Exception("Could not complete activation code.");
            }

            $stmt->close();

            /* All four database operations succeeded. */
            $db->commit();

            $success = true;

            /* Clear entered sensitive values. */
            $password = "";
            $confirmPassword = "";
            $activationCode = "";

            $_SESSION["ravi5_register_csrf"] = bin2hex(random_bytes(32));

        } catch (Throwable $e) {

            try {
                $db->rollback();
            } catch (Throwable $ignored) {
                // Nothing further to do.
            }

            error_log("Ravi5 registration error: " . $e->getMessage());

            /*
             * Show expected validation messages.
             * Hide unexpected database details.
             */
            $knownMessages = [
                "Invalid activation code.",
                "This activation code has already been used or disabled.",
                "This activation code has already been used.",
                "This activation code has expired.",
                "This username is already in use. Please choose another.",
                "Could not create a unique patient ID. Please try again."
            ];

            if (in_array($e->getMessage(), $knownMessages, true)) {
                $error = $e->getMessage();
            } else {
                $error = "Registration could not be completed. Please check your details or try again later.";
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Ravi5 New Patient Registration</title>
<style>
body {
    font-family: Arial, sans-serif;
    background: #f1f4f8;
    margin: 0;
    padding: 20px;
}
.container {
    max-width: 580px;
    margin: 25px auto;
    background: white;
    padding: 25px;
    border-radius: 9px;
    box-shadow: 0 2px 12px rgba(0,0,0,.10);
    box-sizing: border-box;
}
h2 { text-align:center; color:#263b55; }
label {
    display:block;
    margin-top:14px;
    font-weight:bold;
}
input, select {
    width:100%;
    box-sizing:border-box;
    padding:11px;
    margin-top:6px;
    border:1px solid #ccc;
    border-radius:5px;
    font-size:15px;
}
button {
    width:100%;
    padding:13px;
    margin-top:22px;
    background:#1769aa;
    color:white;
    border:0;
    border-radius:5px;
    font-size:16px;
    cursor:pointer;
}
.error, .success {
    padding:13px;
    border-radius:5px;
    margin-top:15px;
    line-height:1.5;
}
.error { background:#ffe6e6; color:#a00000; }
.success { background:#e5f5e8; color:#17632a; }
.small { color:#666; font-size:13px; line-height:1.5; }
a { color:#1769aa; }
</style>
</head>
<body>
<div class="container">

<h2>New Patient Registration</h2>
<p class="small">
Register using the activation code supplied with your monitoring service.
Your account will require administrator approval before login.
</p>

<?php if ($success): ?>

<div class="success">
    <strong>Registration completed successfully.</strong><br><br>
    Your patient ID is:
    <strong><?php echo h($patientId); ?></strong><br><br>
    Your username is:
    <strong><?php echo h($username); ?></strong><br><br>
    Your registration is now pending approval by the administrator.
    You can log in after the administrator enables your account
    and device assignment through Ravi4.
</div>

<p style="text-align:center; margin-top:22px;">
    <a href="login.php">Return to Patient Login</a>
</p>

<?php else: ?>

<?php if ($error !== ""): ?>
<div class="error"><?php echo h($error); ?></div>
<?php endif; ?>

<form method="POST" action="register.php">

<input type="hidden" name="csrf"
value="<?php echo h($_SESSION["ravi5_register_csrf"]); ?>">

<label>Controller Activation Code *</label>
<input type="text" name="activation_code"
value="<?php echo h($_POST["activation_code"] ?? ""); ?>"
placeholder="R5-XXXXXXXXXXXXXXXXXXXXXXXX"
maxlength="27" required>

<label>Patient Full Name *</label>
<input type="text" name="full_name"
value="<?php echo h($fullName); ?>"
maxlength="100" required>

<label>Age</label>
<input type="number" name="age"
value="<?php echo h($age); ?>"
min="0" max="120">

<label>Blood Group</label>
<input type="text" name="blood_group"
value="<?php echo h($bloodGroup); ?>"
maxlength="5" placeholder="Example: O+">

<label>Gender</label>
<select name="gender">
    <option value="">Select</option>
    <option value="Male" <?php echo $gender === "Male" ? "selected" : ""; ?>>Male</option>
    <option value="Female" <?php echo $gender === "Female" ? "selected" : ""; ?>>Female</option>
    <option value="Other" <?php echo $gender === "Other" ? "selected" : ""; ?>>Other</option>
</select>

<label>Contact Number</label>
<input type="text" name="contact"
value="<?php echo h($contact); ?>"
maxlength="150">

<label>Email Address</label>
<input type="email" name="email"
value="<?php echo h($email); ?>"
maxlength="150">

<label>Choose Username *</label>
<input type="text" name="username"
value="<?php echo h($username); ?>"
maxlength="50" autocomplete="username" required>

<label>Create Password *</label>
<input type="password" name="password"
minlength="8" autocomplete="new-password" required>

<label>Confirm Password *</label>
<input type="password" name="confirm_password"
minlength="8" autocomplete="new-password" required>

<button type="submit">Register New Patient</button>

</form>

<?php endif; ?>

<p class="small" style="text-align:center; margin-top:20px;">
Already registered? <a href="login.php">Patient Login</a>
</p>

</div>
</body>
</html>
