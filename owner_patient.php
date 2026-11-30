<?php
/*
=========================================================
RAVI5 PATIENT MONITORING SYSTEM
FILE: owner_patient.php

PURPOSE:
1. Patient-only full monitoring report.
2. Require patient_access.php authentication.
3. Show only the authenticated patient's information.
4. Show that patient's device assignments.
5. Show that patient's monitoring readings.
6. Show that patient's alerts.

SECURITY:
- Patient ID is taken only from the authenticated session.
- URL patient_id is deliberately ignored.
- This page does not use the Ravi4 administrator login.
- This page is read-only.
=========================================================
*/

require_once __DIR__ . "/patient_access.php";

date_default_timezone_set("Asia/Kolkata");

if (!isset($db) || !($db instanceof mysqli)) {
    die("Database connection is not available.");
}

$patient_id   = (string)$patient_id;
$patient_name = (string)$patient_name;
$device_id    = (string)$device_id;

function ravi5_report_h($value) {
    return htmlspecialchars((string)($value ?? ""), ENT_QUOTES, "UTF-8");
}

function ravi5_report_value($value) {
    if ($value === null || $value === "") {
        return "—";
    }
    return htmlspecialchars((string)$value, ENT_QUOTES, "UTF-8");
}

$patient = null;
$assignments = [];
$readings = [];
$alerts = [];
$page_errors = [];

/* -------------------------------------------------------
   1. PATIENT DETAILS
------------------------------------------------------- */

$stmt = $db->prepare("
    SELECT
        patient_id,
        full_name,
        age,
        blood_group,
        gender,
        contact,
        email,
        notes,
        created_at
    FROM patients
    WHERE patient_id = ?
    LIMIT 1
");

if ($stmt) {
    $stmt->bind_param("s", $patient_id);
    $stmt->execute();

    $result = $stmt->get_result();
    $patient = $result ? $result->fetch_assoc() : null;

    $stmt->close();
} else {
    error_log("Ravi5 report patient query error: " . $db->error);
    $page_errors[] = "Patient information could not be loaded.";
}

/* -------------------------------------------------------
   2. DEVICE ASSIGNMENTS FOR THIS PATIENT ONLY
------------------------------------------------------- */

$stmt = $db->prepare("
    SELECT
        device_id,
        description,
        enabled,
        start_date_time,
        end_date_time
    FROM patient_devices
    WHERE patient_id = ?
    ORDER BY device_id
");

if ($stmt) {
    $stmt->bind_param("s", $patient_id);
    $stmt->execute();

    $result = $stmt->get_result();

    if ($result) {
        while ($row = $result->fetch_assoc()) {
            $assignments[] = $row;
        }
    }

    $stmt->close();
} else {
    error_log("Ravi5 report assignment query error: " . $db->error);
    $page_errors[] = "Device assignment information could not be loaded.";
}

/* -------------------------------------------------------
   3. MONITORING READINGS FOR THIS PATIENT ONLY
------------------------------------------------------- */

$stmt = $db->prepare("
    SELECT
        recorded_at,
        device_id,
        room_temperature,
        humidity,
        bpm,
        spo2,
        body_temperature,
        mode
    FROM monitoring_readings
    WHERE patient_id = ?
    ORDER BY recorded_at DESC
    LIMIT 200
");

if ($stmt) {
    $stmt->bind_param("s", $patient_id);
    $stmt->execute();

    $result = $stmt->get_result();

    if ($result) {
        while ($row = $result->fetch_assoc()) {
            $readings[] = $row;
        }
    }

    $stmt->close();
} else {
    error_log("Ravi5 report readings query error: " . $db->error);
    $page_errors[] = "Monitoring readings could not be loaded.";
}

/* -------------------------------------------------------
   4. ALERTS FOR THIS PATIENT ONLY
------------------------------------------------------- */

$stmt = $db->prepare("
    SELECT
        recorded_at,
        device_id,
        parameter_name,
        measured_value,
        alert_message,
        acknowledged
    FROM alerts
    WHERE patient_id = ?
    ORDER BY recorded_at DESC
    LIMIT 200
");

if ($stmt) {
    $stmt->bind_param("s", $patient_id);
    $stmt->execute();

    $result = $stmt->get_result();

    if ($result) {
        while ($row = $result->fetch_assoc()) {
            $alerts[] = $row;
        }
    }

    $stmt->close();
} else {
    error_log("Ravi5 report alerts query error: " . $db->error);
    $page_errors[] = "Alert information could not be loaded.";
}

?>
<!DOCTYPE html>
<html lang="en">
<head>

<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">

<title>Ravi5 Patient Full Report</title>

<style>
    body {
        font-family: Arial, sans-serif;
        background: #f1f4f8;
        margin: 0;
        padding: 15px;
        color: #263238;
    }

    .container {
        max-width: 1250px;
        margin: auto;
    }

    .panel {
        background: white;
        padding: 18px;
        margin-bottom: 18px;
        border-radius: 8px;
        box-shadow: 0 2px 8px rgba(0,0,0,0.08);
    }

    h1, h2 {
        color: #263b55;
        margin-top: 0;
    }

    .top-links {
        margin-bottom: 15px;
    }

    .button {
        display: inline-block;
        padding: 10px 15px;
        margin: 4px;
        background: #1769aa;
        color: white;
        text-decoration: none;
        border-radius: 5px;
    }

    .logout {
        background: #a83232;
    }

    .error {
        background: #ffe6e6;
        color: #900;
        padding: 10px;
        margin-bottom: 10px;
        border-radius: 5px;
    }

    .info-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
        gap: 12px;
    }

    .info-item {
        background: #f7f9fb;
        padding: 12px;
        border-radius: 5px;
    }

    .info-item strong {
        display: block;
        margin-bottom: 5px;
        color: #42566b;
    }

    .table-wrap {
        overflow-x: auto;
    }

    table {
        width: 100%;
        border-collapse: collapse;
        min-width: 750px;
    }

    th, td {
        border: 1px solid #ddd;
        padding: 9px;
        text-align: left;
        font-size: 13px;
        vertical-align: top;
    }

    th {
        background: #eaf0f6;
        color: #263b55;
    }

    tr:nth-child(even) {
        background: #fafafa;
    }

    .empty {
        color: #777;
        padding: 12px;
    }

    @media print {
        body {
            background: white;
            padding: 0;
        }

        .panel {
            box-shadow: none;
            border: 1px solid #ddd;
            break-inside: avoid;
        }

        .top-links {
            display: none;
        }
    }

    @media (max-width: 600px) {
        body { padding: 8px; }
        .panel { padding: 12px; }
    }
</style>

</head>

<body>

<div class="container">

    <div class="panel">

        <div class="top-links">
            <a class="button" href="owner.php">Back to Dashboard</a>
            <a class="button" href="#" onclick="window.print(); return false;">Print Report</a>
            <a class="button logout" href="logout.php">Logout</a>
        </div>

        <h1>Patient Monitoring Full Report</h1>

        <p>Ravi5 Patient Monitoring System</p>

        <p>
            <strong>Patient:</strong>
            <?php echo ravi5_report_h($patient_name); ?>

            &nbsp; | &nbsp;

            <strong>Patient ID:</strong>
            <?php echo ravi5_report_h($patient_id); ?>

            &nbsp; | &nbsp;

            <strong>Device:</strong>
            <?php echo ravi5_report_h($device_id); ?>
        </p>

        <p>
            <strong>Report generated:</strong>
            <?php echo date("d-m-Y h:i:s A"); ?>
        </p>

    </div>

    <?php foreach ($page_errors as $message): ?>
        <div class="error">
            <?php echo ravi5_report_h($message); ?>
        </div>
    <?php endforeach; ?>

    <div class="panel">

        <h2>Patient Information</h2>

        <?php if ($patient): ?>

            <div class="info-grid">

                <div class="info-item">
                    <strong>Patient Name</strong>
                    <?php echo ravi5_report_h($patient["full_name"]); ?>
                </div>

                <div class="info-item">
                    <strong>Patient ID</strong>
                    <?php echo ravi5_report_h($patient["patient_id"]); ?>
                </div>

                <div class="info-item">
                    <strong>Age</strong>
                    <?php echo ravi5_report_value($patient["age"]); ?>
                </div>

                <div class="info-item">
                    <strong>Gender</strong>
                    <?php echo ravi5_report_value($patient["gender"]); ?>
                </div>

                <div class="info-item">
                    <strong>Blood Group</strong>
                    <?php echo ravi5_report_value($patient["blood_group"]); ?>
                </div>

                <div class="info-item">
                    <strong>Contact</strong>
                    <?php echo ravi5_report_value($patient["contact"]); ?>
                </div>

                <div class="info-item">
                    <strong>Email</strong>
                    <?php echo ravi5_report_value($patient["email"]); ?>
                </div>

                <div class="info-item">
                    <strong>Notes</strong>
                    <?php echo ravi5_report_value($patient["notes"]); ?>
                </div>

            </div>

        <?php else: ?>

            <p class="empty">Patient details were not found.</p>

        <?php endif; ?>

    </div>

    <div class="panel">

        <h2>Device Assignment History</h2>

        <?php if (count($assignments) > 0): ?>

            <div class="table-wrap">

                <table>

                    <tr>
                        <th>Device ID</th>
                        <th>Description</th>
                        <th>Enabled</th>
                        <th>Start Date / Time</th>
                        <th>End Date / Time</th>
                    </tr>

                    <?php foreach ($assignments as $assignment): ?>

                        <tr>
                            <td><?php echo ravi5_report_h($assignment["device_id"]); ?></td>
                            <td><?php echo ravi5_report_value($assignment["description"]); ?></td>
                            <td>
                                <?php echo ((int)$assignment["enabled"] === 1) ? "Yes" : "No"; ?>
                            </td>
                            <td><?php echo ravi5_report_value($assignment["start_date_time"]); ?></td>
                            <td><?php echo ravi5_report_value($assignment["end_date_time"]); ?></td>
                        </tr>

                    <?php endforeach; ?>

                </table>

            </div>

        <?php else: ?>

            <p class="empty">No device assignment records found.</p>

        <?php endif; ?>

    </div>

    <div class="panel">

        <h2>Monitoring Readings — Latest 200 Records</h2>

        <?php if (count($readings) > 0): ?>

            <div class="table-wrap">

                <table>

                    <tr>
                        <th>Date / Time</th>
                        <th>Device ID</th>
                        <th>Room Temp (°C)</th>
                        <th>Humidity (%)</th>
                        <th>BPM</th>
                        <th>SpO2 (%)</th>
                        <th>Body Temp (°C)</th>
                        <th>Mode</th>
                    </tr>

                    <?php foreach ($readings as $reading): ?>

                        <tr>
                            <td><?php echo ravi5_report_h($reading["recorded_at"]); ?></td>
                            <td><?php echo ravi5_report_h($reading["device_id"]); ?></td>
                            <td><?php echo ravi5_report_value($reading["room_temperature"]); ?></td>
                            <td><?php echo ravi5_report_value($reading["humidity"]); ?></td>
                            <td><?php echo ravi5_report_value($reading["bpm"]); ?></td>
                            <td><?php echo ravi5_report_value($reading["spo2"]); ?></td>
                            <td><?php echo ravi5_report_value($reading["body_temperature"]); ?></td>
                            <td><?php echo ravi5_report_value($reading["mode"]); ?></td>
                        </tr>

                    <?php endforeach; ?>

                </table>

            </div>

        <?php else: ?>

            <p class="empty">No monitoring readings found for this patient.</p>

        <?php endif; ?>

    </div>

    <div class="panel">

        <h2>Alerts — Latest 200 Records</h2>

        <?php if (count($alerts) > 0): ?>

            <div class="table-wrap">

                <table>

                    <tr>
                        <th>Date / Time</th>
                        <th>Device ID</th>
                        <th>Parameter</th>
                        <th>Measured Value</th>
                        <th>Alert Message</th>
                        <th>Acknowledged</th>
                    </tr>

                    <?php foreach ($alerts as $alert): ?>

                        <tr>
                            <td><?php echo ravi5_report_h($alert["recorded_at"]); ?></td>
                            <td><?php echo ravi5_report_h($alert["device_id"]); ?></td>
                            <td><?php echo ravi5_report_h($alert["parameter_name"]); ?></td>
                            <td><?php echo ravi5_report_value($alert["measured_value"]); ?></td>
                            <td><?php echo ravi5_report_value($alert["alert_message"]); ?></td>
                            <td>
                                <?php echo ((int)$alert["acknowledged"] === 1) ? "Yes" : "No"; ?>
                            </td>
                        </tr>

                    <?php endforeach; ?>

                </table>

            </div>

        <?php else: ?>

            <p class="empty">No alerts found for this patient.</p>

        <?php endif; ?>

    </div>

    <p style="text-align:center;color:#777;font-size:12px;">
        Ravi5 Patient Monitoring System — Patient report
    </p>

</div>

</body>
</html>
