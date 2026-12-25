// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
// Entrée dans un fichier, puits dans un autre (1.5.1, Q1) : jamais exécuté.
package main

import "os"

func readDoc(name string) ([]byte, error) {
	path := "/srv/" + name
	// flow: interfile/go/main.go:9
	// ruleid: scanoria-go-taint-path
	return os.ReadFile(path)
}
