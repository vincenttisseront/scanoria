<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
// Cas annotés des règles de teinte étendues (1.6.1, Q1) : jamais exécuté.
$host = $_GET['host'];
// ruleid: scanoria-php-taint-command
system('ping ' . $host);
// ok: scanoria-php-taint-command
system('ping ' . escapeshellarg($host));
// ruleid: scanoria-php-taint-command
system('ping ' . escapeshellcmd($host));
// ruleid: scanoria-php-taint-include
include('pages/' . $_GET['p'] . '.php');
// ok: scanoria-php-taint-include
include('pages/' . basename($_GET['p']) . '.php');
// ruleid: scanoria-php-taint-code
eval(basename($_GET['c'])); // NOSONAR : faille voulue, jamais exécutée
// ok: scanoria-php-taint-code
eval('return 1;'); // NOSONAR : cas sûr de la règle, jamais exécuté
$q = "SELECT * FROM t WHERE n = '" . $_POST['n'] . "'";
// ruleid: scanoria-php-taint-sql
mysqli_query($db, $q);
// ok: scanoria-php-taint-sql
$pdo->query('SELECT * FROM t WHERE id = ' . intval($_GET['id']));
// ruleid: scanoria-php-taint-path
readfile('/srv/' . $_GET['f']);
// ok: scanoria-php-taint-path
readfile('/srv/' . basename($_GET['f']));
// ruleid: scanoria-php-taint-xss
echo '<p>' . $_GET['x'] . '</p>';
// ok: scanoria-php-taint-xss
echo '<p>' . htmlspecialchars($_GET['x']) . '</p>';
// ruleid: scanoria-php-taint-deserialization
unserialize($_COOKIE['s']);
