<?php
/*
=========================================================
RAVI5 PATIENT MONITORING SYSTEM
FILE: generate_code.php

PURPOSE:
1. Supplier generates activation codes.
2. Each code belongs to one controller.
3. Each code can register one patient only.
4. Only the SHA-256 hash is stored in the database.

SECURITY:
- Requires RAVI5_CODE_ADMIN_KEY in Render Environment.
- Never give this key to patients.
=========================================================
*/

require_once __DIR__ . "/config.php";

date_default_timezone_set("Asia/Kolkata");

if (!isset($db) || !($db instanceof mysqli)) {
    http_response_code(500);
    exit("Database connection unavailable.");
}

header("X-Robots-Tag: noindex, nofollow");

$supplierKey = getenv("RAVI5_CODE_ADMIN_KEY");

if (!$supplierKey) {
    http_response_code(500);
    exit("RAVI5_CODE_ADMIN_KEY is not configured in Render.");
}

function h($value) {
    return htmlspecialchars((string)$value, ENT_QUOTES, "UTF-8");
}

/* Create activation-code table if necessary. */
$sql = "
CREATE TABLE IF NOT EXISTS controller_activation_codes (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    device_id VARCHAR(32) NOT NULL,
    activation_code_hash CHAR(64) NOT NULL,
    max_uses INT UNSIGNED NOT NULL DEFAULT 1,
    used_count INT UNSIGNED NOT NULL DEFAULT 0,
    enabled TINYINT(1) NOT NULL DEFAULT 1,
    expires_at DATETIME DEFAULT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_activation_code_hash (activation_code_hash),
    KEY idx_activation_device (device_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
";

if (!$db->query($sql)) {
    error_log("Ravi5 activation table error: " . $db->error);
    exit("Could not create activation-code table.");
}

/* Create CSRF token. */
if (empty($_SESSION["ravi5_code_csrf"])) {
    $_SESSION["ravi5_code_csrf"] = bin2hex(random_bytes(32));
}

$error = "";
$message = "";
$generatedCode = "";
$generatedDevice = "";

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    $enteredKey = (string)($_POST["supplier_key"] ?? "");
    $deviceId = trim((string)($_POST["device_id"] ?? ""));
    $csrf = (string)($_POST["csrf"] ?? "");

    if (!hash_equals($_SESSION["ravi5_code_csrf"], $csrf)) {
        $error = "Invalid form request. Please reload the page.";

    } elseif (!hash_equals($supplierKey, $enteredKey)) {
        $error = "Invalid supplier access key.";

    } elseif (
        $deviceId === "" ||
        strlen($deviceId) > 32 ||
        !preg_match('/^[A-Za-z0-9_-]+$/', $deviceId)
    ) {
        $error = "Enter a valid controller ID, for example ESP32-01.";

    } else {

        try {
            $generatedCode = "R5-" . strtoupper(bin2hex(random_bytes(12)));
            $codeHash = hash("sha256", $generatedCode);

            $maxUses = 1;
            $usedCount = 0;
            $enabled = 1;
            $expiresAt = date("Y-m-d H:i:s", strtotime("+90 days"));

            $stmt = $db->prepare("
                INSERT INTO controller_activation_codes
                (device_id, activation_code_hash, max_uses,
                 used_count, enabled, expires_at)
                VALUES (?, ?, ?, ?, ?, ?)
            ");

            if (!$stmt) {
                throw new Exception("Database prepare failed.");
            }

            $stmt->bind_param(
                "ssiiis",
                $deviceId,
                $codeHash,
                $maxUses,
                $usedCount,
                $enabled,
                $expiresAt
            );

            if (!$stmt->execute()) {
                throw new Exception("Database insert failed.");
            }

            $stmt->close();

            $generatedDevice = $deviceId;
            $message = "Activation code generated successfully.";

            /* Rotate CSRF token after successful generation. */
            $_SESSION["ravi5_code_csrf"] = bin2hex(random_bytes(32));

        } catch (Throwable $e) {
            error_log("Ravi5 code generation: " . $e->getMessage());
            $error = "Could not generate the activation code.";
            $generatedCode = "";
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Ravi5 Activation Code Generator</title>
<style>
body {
    font-family: Arial, sans-serif;
    background: #f1f4f8;
    padding: 20px;
}
.container {
    max-width: 520px;
    margin: 35px auto;
    background: white;
    padding: 25px;
    border-radius: 9px;
    box-shadow: 0 2px 12px rgba(0,0,0,.10);
}
h2 { text-align: center; color: #17365d; }
label { display:block; margin-top:16px; font-weight:bold; }
input {
    width:100%;
    box-sizing:border-box;
    padding:12px;
    margin-top:7px;
    border:1px solid #bbb;
    border-radius:5px;
    font-size:16px;
}
button {
    width:100%;
    padding:13px;
    margin-top:20px;
    border:0;
    border-radius:5px;
    background:#1769aa;
    color:white;
    font-size:16px;
    cursor:pointer;
}
.message, .error, .codebox {
    padding:13px;
    margin-top:15px;
    border-radius:5px;
}
.message { background:#e5f5e8; color:#17632a; }
.error { background:#fde8e8; color:#a00000; }
.codebox {
    background:#fff8d9;
    border:2px solid #e0b52c;
    text-align:center;
}
.code {
    font-size:20px;
    font-weight:bold;
    overflow-wrap:anywhere;
    color:#17365d;
}
.small { font-size:13px; color:#555; line-height:1.5; }
</style>
</head>
<body>
<div class="container">

<h2>Ravi5 Activation Code Generator</h2>

<p class="small">
Generate a separate single-use code for each new patient.
Several patients can share the same controller, but each
patient must receive a different activation code.
</p>

<?php if ($message): ?>
<div class="message"><?php echo h($message); ?></div>
<?php endif; ?>

<?php if ($error): ?>
<div class="error"><?php echo h($error); ?></div>
<?php endif; ?>

<?php if ($generatedCode): ?>
<div class="codebox">
    <p><strong>NEW ACTIVATION CODE</strong></p>
    <div class="code"><?php echo h($generatedCode); ?></div>
    <p class="small">
        Controller: <?php echo h($generatedDevice); ?><br>
        Valid for 90 days<br>
        Maximum registrations: 1
    </p>
    <p class="small">
        Copy and give this code to the patient.
        It will not be displayed again.
    </p>
    <button type="button" onclick="copyCode()">Copy Code</button>
</div>
<script>
function copyCode() {
    const code = <?php echo json_encode($generatedCode); ?>;
    navigator.clipboard.writeText(code)
        .then(() => alert("Code copied."))
        .catch(() => alert("Please copy the code manually."));
}
</script>
<?php endif; ?>

<form method="POST" action="generate_code.php">
    <input type="hidden" name="csrf"
        value="<?php echo h($_SESSION["ravi5_code_csrf"]); ?>">

    <label>Supplier Access Key</label>
    <input type="password" name="supplier_key"
        autocomplete="off" required>

    <label>Controller / Device ID</label>
    <input type="text" name="device_id"
        maxlength="32" placeholder="ESP32-01" required>

    <button type="submit">Generate New Activation Code</button>
</form>

<p class="small">
The activation code is used on the Ravi5 registration website.
It is not entered into controller firmware.
</p>

</div>
</body>
</html>
