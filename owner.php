<?php
/*
=========================================================
RAVI5 PATIENT MONITORING SYSTEM
File: owner.php

PURPOSE:
1. Ravi5 is for PATIENT access only.
2. This file redirects the patient to index.php.
3. index.php checks patient login and device authorization.
4. No owner administration functions are provided here.

IMPORTANT:
- Install this file in the RAVI5 project only.
- Do not change or replace any Ravi4 files.
=========================================================
*/

// Send the browser to the patient dashboard.
// The index.php file will perform the patient access checks.
header("Location: index.php");
exit;
?>
