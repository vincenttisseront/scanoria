package main

import (
	"net/http"
)

func main() {
	http.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {})
	http.HandleFunc("/proxy", func(w http.ResponseWriter, r *http.Request) {})
	_ = http.ListenAndServe(":8080", nil)
}
