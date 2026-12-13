package main

import (
	"embed"
	"net/http"
)

//go:embed stats_ui/*
var statsUI embed.FS

func statsUIFile(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := statsUI.ReadFile("stats_ui/" + name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write(body)
	}
}

func registerStatsUI(mux *http.ServeMux) {
	mux.HandleFunc("/connections.js", handleUI)
	mux.HandleFunc("/veepin", statsUIFile("veepin.html", "text/html; charset=utf-8"))
	mux.HandleFunc("/ssh-gate", statsUIFile("ssh-gate.html", "text/html; charset=utf-8"))
	mux.HandleFunc("/stats.js", statsUIFile("stats.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("/stats.css", statsUIFile("stats.css", "text/css; charset=utf-8"))
}
