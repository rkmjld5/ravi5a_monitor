<?php
/*
=========================================================
RAVI5 PATIENT MONITORING SYSTEM
FILE: logout.php

PURPOSE:
1. Log out the Ravi5 patient.
2. Clear patient session information.
3. Destroy the session.
4. Return to patient login page.

This file is for Ravi5 only.
=========================================================
*/

require_once __DIR__ . "/config.php";

// Clear all session variables.
$_SESSION = [];

// Expire the session cookie.
if (ini_get("session.use_cookies")) {

    $params = session_get_cookie_params();

    setcookie(
        session_name(),
        "",
        time() - 42000,
        $params["path"],
        $params["domain"],
        $params["secure"],
        $params["httponly"]
    );
}

// Destroy the patient session.
session_destroy();

// Return to patient login.
header("Location: login.php");
exit;
?>
