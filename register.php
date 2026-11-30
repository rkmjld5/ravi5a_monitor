<?php
/*
=========================================================
RAVI5A PATIENT MONITORING SYSTEM
FILE: register.php

PURPOSE:
1. Allow consumers to register themselves.
2. No controller activation code is required.
3. Patient enters the Controller ID directly.
4. Automatically generate a new Patient ID.
5. Create patient record.
6. Create disabled patient/device assignment.
7. Create disabled patient login account.

APPROVAL:
Ravi4 administrator must enable BOTH:
    web_users.enabled
    patient_devices.enabled

Only then can the patient log in.

DATABASE:
Uses the existing patient_monitor database.

TABLES:
    patients
    patient_devices
    web_users

RAVI5A ONLY.
Do not change Ravi4 or Ravi5 files.
=========================================================
*/

require_once __DIR__ . "/config.php";

date_default_timezone_set("Asia/Kolkata");

if (!isset($db) || !($db instanceof mysqli)) {
    http_response_code(500);
    exit("Database connection is not available.");
}

// -------------------------------------------------------
// 1. HTML OUTPUT ESCAPING
// -------------------------------------------------------

function ravi5a_h($value)
{
    return htmlspecialchars((string)$value, ENT_QUOTES, "UTF-8");
}

// -------------------------------------------------------
// 2. CSRF PROTECTION
// -------------------------------------------------------

if (empty($_SESSION["ravi5a_register_csrf"])) {
    $_SESSION["ravi5a_register_csrf"] = bin2hex(random_bytes(32));
}

// -------------------------------------------------------
// 3. FORM VARIABLES
// -------------------------------------------------------

$error = "";
$success = false;

$deviceId = "";
$fullName = "";
$age = "";
$bloodGroup = "";
$gender = "";
$contact = "";
$email = "";
$username = "";


// -------------------------------------------------------
// 4. PROCESS REGISTRATION
// -------------------------------------------------------

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    $csrf = (string)($_POST["csrf"] ?? "");

    $deviceId = strtoupper(trim((string)($_POST["device_id"] ?? "")));
    $fullName = trim((string)($_POST["full_name"] ?? ""));
    $age = trim((string)($_POST["age"] ?? ""));
    $bloodGroup = trim((string)($_POST["blood_group"] ?? ""));
    $gender = trim((string)($_POST["gender"] ?? ""));
    $contact = trim((string)($_POST["contact"] ?? ""));
    $email = trim((string)($_POST["email"] ?? ""));
    $username = trim((string)($_POST["username"] ?? ""));

    $password = (string)($_POST["password"] ?? "");
    $confirmPassword = (string)($_POST["confirm_password"] ?? "");


    // ---------------------------------------------------
    // 5. VALIDATE FORM
    // ---------------------------------------------------

    if (!hash_equals($_SESSION["ravi5a_register_csrf"], $csrf)) {

        $error = "Invalid form request. Please reload the page.";

    } elseif (
        $deviceId === "" ||
        strlen($deviceId) > 32 ||
        !preg_match('/^[A-Z0-9_-]+$/', $deviceId)
    ) {

        $error = "Please enter a valid Controller ID.";

    } elseif ($fullName === "" || strlen($fullName) > 100) {

        $error = "Please enter your full name (maximum 100 characters).";

    } elseif (
        $age !== "" &&
        (!ctype_digit($age) || (int)$age > 120)
    ) {

        $error = "Please enter a valid age between 0 and 120.";

    } elseif (strlen($bloodGroup) > 5) {

        $error = "Blood group must not exceed 5 characters.";

    } elseif (strlen($gender) > 20) {

        $error = "Please enter a valid gender.";

    } elseif (strlen($contact) > 150) {

        $error = "Contact details must not exceed 150 characters.";

    } elseif (
        strlen($email) > 150 ||
        ($email !== "" && !filter_var($email, FILTER_VALIDATE_EMAIL))
    ) {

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


        // ------------------------------------------------
        // 6. START DATABASE TRANSACTION
        // ------------------------------------------------

        try {

            $db->begin_transaction();


            // --------------------------------------------
            // 7. CHECK DUPLICATE USERNAME
            // --------------------------------------------

            $check = $db->prepare("
                SELECT id
                FROM web_users
                WHERE username = ?
                LIMIT 1
            ");

            if (!$check) {
                throw new Exception("Could not check username.");
            }

            $check->bind_param("s", $username);

            if (!$check->execute()) {
                throw new Exception("Could not check username.");
            }

            $check->store_result();

            $usernameExists = ($check->num_rows > 0);

            $check->close();

            if ($usernameExists) {
                throw new Exception(
                    "This username is already in use. Please choose another."
                );
            }


            // --------------------------------------------
            // 8. GENERATE UNIQUE PATIENT ID
            // Example: P-A1B2C3D4E5
            // --------------------------------------------

            $patientId = "";

            for ($attempt = 0; $attempt < 5; $attempt++) {

                $candidate = "P-" . strtoupper(bin2hex(random_bytes(5)));

                $checkPatient = $db->prepare("
                    SELECT patient_id
                    FROM patients
                    WHERE patient_id = ?
                    LIMIT 1
                ");

                if (!$checkPatient) {
                    throw new Exception("Could not generate patient ID.");
                }

                $checkPatient->bind_param("s", $candidate);

                if (!$checkPatient->execute()) {
                    throw new Exception("Could not generate patient ID.");
                }

                $checkPatient->store_result();

                $exists = ($checkPatient->num_rows > 0);

                $checkPatient->close();

                if (!$exists) {
                    $patientId = $candidate;
                    break;
                }
            }

            if ($patientId === "") {
                throw new Exception(
                    "Could not create a unique patient ID. Please try again."
                );
            }


            // --------------------------------------------
            // 9. PREPARE OPTIONAL PATIENT DETAILS
            // --------------------------------------------

            $patientAge = ($age === "") ? null : (int)$age;
            $patientBlood = ($bloodGroup === "") ? null : $bloodGroup;
            $patientGender = ($gender === "") ? null : $gender;
            $patientContact = ($contact === "") ? null : $contact;
            $patientEmail = ($email === "") ? null : $email;


            // --------------------------------------------
            // 10. INSERT PATIENT RECORD
            // --------------------------------------------

            $stmt = $db->prepare("
                INSERT INTO patients
                    (
                        patient_id,
                        full_name,
                        age,
                        blood_group,
                        gender,
                        contact,
                        email
                    )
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


            // --------------------------------------------
            // 11. CREATE DISABLED DEVICE ASSIGNMENT
            //
            // Multiple patients may share one controller.
            // Each patient receives a separate assignment.
            //
            // Ravi4 administrator must enable this record.
            // --------------------------------------------

            $assignmentEnabled = 0;

            $description = "Ravi5A self-registration - pending approval";

            $stmt = $db->prepare("
                INSERT INTO patient_devices
                    (
                        device_id,
                        patient_id,
                        description,
                        enabled
                    )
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


            // --------------------------------------------
            // 12. CREATE DISABLED PATIENT LOGIN
            //
            // Ravi4 administrator must enable this account.
            // --------------------------------------------

            $passwordHash = password_hash(
                $password,
                PASSWORD_DEFAULT
            );

            $role = "patient";
            $loginEnabled = 0;

            $stmt = $db->prepare("
                INSERT INTO web_users
                    (
                        username,
                        patient_id,
                        password_hash,
                        role,
                        enabled,
                        device_id,
                        valid_from,
                        valid_until
                    )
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


            // --------------------------------------------
            // 13. COMPLETE REGISTRATION
            //
            // All three records are saved together.
            // --------------------------------------------

            $db->commit();

            $success = true;

            // Clear sensitive values.
            $password = "";
            $confirmPassword = "";

            // Renew CSRF token.
            $_SESSION["ravi5a_register_csrf"] =
                bin2hex(random_bytes(32));


        } catch (Throwable $e) {

            // Undo all registration operations if anything fails.
            try {
                $db->rollback();
            } catch (Throwable $ignored) {
                // Nothing further to do.
            }

            error_log(
                "Ravi5A registration error: " . $e->getMessage()
            );

            $knownMessages = [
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

<title>Ravi5A New Patient Registration</title>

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

h2 {
    text-align: center;
    color: #263b55;
}

label {
    display: block;
    margin-top: 14px;
    font-weight: bold;
}

input, select {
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
    padding: 13px;
    margin-top: 22px;
    background: #1769aa;
    color: white;
    border: 0;
    border-radius: 5px;
    font-size: 16px;
    cursor: pointer;
}

.error, .success {
    padding: 13px;
    border-radius: 5px;
    margin-top: 15px;
    line-height: 1.5;
}

.error {
    background: #ffe6e6;
    color: #a00000;
}

.success {
    background: #e5f5e8;
    color: #17632a;
}

.small {
    color: #666;
    font-size: 13px;
    line-height: 1.5;
}

a {
    color: #1769aa;
}

</style>

</head>

<body>

<div class="container">

<h2>Ravi5A - New Patient Registration</h2>

<p class="small">
Enter your monitoring controller ID and personal details.
Your registration will require administrator approval
before you can log in.
</p>


<?php if ($success): ?>

<div class="success">

    <strong>Registration completed successfully.</strong>
    <br><br>

    Your Patient ID is:
    <strong><?php echo ravi5a_h($patientId); ?></strong>

    <br><br>

    Your Controller ID is:
    <strong><?php echo ravi5a_h($deviceId); ?></strong>

    <br><br>

    Your Username is:
    <strong><?php echo ravi5a_h($username); ?></strong>

    <br><br>

    Your registration is pending administrator approval.

    The administrator must enable both your patient login
    and your device assignment in Ravi4 before you can log in.

</div>

<p style="text-align:center; margin-top:22px;">

    <a href="login.php">Return to Patient Login</a>

</p>


<?php else: ?>


<?php if ($error !== ""): ?>

<div class="error">
    <?php echo ravi5a_h($error); ?>
</div>

<?php endif; ?>


<form method="POST" action="register.php">

<input
    type="hidden"
    name="csrf"
    value="<?php echo ravi5a_h($_SESSION["ravi5a_register_csrf"]); ?>"
>


<label>Controller ID *</label>

<input
    type="text"
    name="device_id"
    value="<?php echo ravi5a_h($deviceId); ?>"
    maxlength="32"
    placeholder="Example: ESP32-03"
    required
>


<label>Patient Full Name *</label>

<input
    type="text"
    name="full_name"
    value="<?php echo ravi5a_h($fullName); ?>"
    maxlength="100"
    required
>


<label>Age</label>

<input
    type="number"
    name="age"
    value="<?php echo ravi5a_h($age); ?>"
    min="0"
    max="120"
>


<label>Blood Group</label>

<input
    type="text"
    name="blood_group"
    value="<?php echo ravi5a_h($bloodGroup); ?>"
    maxlength="5"
    placeholder="Example: O+"
>


<label>Gender</label>

<select name="gender">

    <option value="">Select</option>

    <option value="Male"
        <?php echo $gender === "Male" ? "selected" : ""; ?>>
        Male
    </option>

    <option value="Female"
        <?php echo $gender === "Female" ? "selected" : ""; ?>>
        Female
    </option>

    <option value="Other"
        <?php echo $gender === "Other" ? "selected" : ""; ?>>
        Other
    </option>

</select>


<label>Contact Number</label>

<input
    type="text"
    name="contact"
    value="<?php echo ravi5a_h($contact); ?>"
    maxlength="150"
>


<label>Email Address</label>

<input
    type="email"
    name="email"
    value="<?php echo ravi5a_h($email); ?>"
    maxlength="150"
>


<label>Choose Username *</label>

<input
    type="text"
    name="username"
    value="<?php echo ravi5a_h($username); ?>"
    maxlength="50"
    autocomplete="username"
    required
>


<label>Create Password *</label>

<input
    type="password"
    name="password"
    minlength="8"
    autocomplete="new-password"
    required
>


<label>Confirm Password *</label>

<input
    type="password"
    name="confirm_password"
    minlength="8"
    autocomplete="new-password"
    required
>


<button type="submit">
    Register New Patient
</button>

</form>

<?php endif; ?>


<p class="small" style="text-align:center; margin-top:20px;">

    Already registered?
    <a href="login.php">Patient Login</a>

</p>

</div>

</body>
</html>
