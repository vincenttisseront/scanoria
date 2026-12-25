<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
// Entrée dans un fichier, puits dans un autre (1.5.1, Q1) : jamais exécuté.
require_once 'lib.php';
$name = $_GET['name'];
read_doc($name);
