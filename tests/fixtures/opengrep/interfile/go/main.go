// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
// Entrée dans un fichier, puits dans un autre (1.6.1, Q1) : jamais exécuté.
package main

import "net/http"

func handler(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	readDoc(name)
}
