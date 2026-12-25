<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
// Entrée dans un fichier, puits dans un autre (1.6.1, Q1) : jamais exécuté.
function read_doc($name) {
    $path = '/srv/' . $name;
    // flow: interfile/php/index.php:6
    // ruleid: scanoria-php-taint-path
    return readfile($path);
}
