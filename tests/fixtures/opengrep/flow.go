// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
// Cas annotés des règles de teinte étendues (1.5.1, Q1) : jamais exécuté.
package main

import (
	"database/sql"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"github.com/gin-gonic/gin"
)

func handler(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	// ruleid: scanoria-go-taint-command
	exec.Command("sh", "-c", "ping "+host).Run()
	// ok: scanoria-go-taint-command
	exec.Command("ping", host).Run()
	// ruleid: scanoria-go-taint-path
	os.ReadFile("/srv/" + r.FormValue("f"))
	// ok: scanoria-go-taint-path
	os.ReadFile("/srv/" + filepath.Base(r.FormValue("f")))
	// ruleid: scanoria-go-taint-ssrf
	http.Get(r.FormValue("u"))
	// ruleid: scanoria-go-taint-redirect
	http.Redirect(w, r, r.FormValue("next"), 302)
	// ok: scanoria-go-taint-redirect
	http.Redirect(w, r, "/home", 302)
}

func query(c *gin.Context, db *sql.DB) {
	q := "SELECT * FROM t WHERE n = '" + c.Query("n") + "'"
	// ruleid: scanoria-go-taint-sql
	db.Query(q)
	// ok: scanoria-go-taint-sql
	db.Query("SELECT * FROM t WHERE n = $1", c.Query("n"))
	id, _ := strconv.Atoi(c.Query("id"))
	// ok: scanoria-go-taint-sql
	db.Query("SELECT * FROM t WHERE id = " + strconv.Itoa(id))
}
