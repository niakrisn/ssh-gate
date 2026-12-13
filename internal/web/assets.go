package web

import (
	"embed"
	"net/http"

	"ssh-gate/internal/web/assets"
)

//go:embed assets/vpn/*
var files embed.FS

func statsUI(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch path {
	case "/", "/peers":
		path = "/peers.html"
	case "/connections":
		path = "/connections.html"
	case "/stats.js", "/stats.css":
	case "/connections.js":
		assets.Local().ServeHTTP(w, r)
		return
	default:
		http.NotFound(w, r)
		return
	}
	assets.File(w, r, files, "assets/vpn"+path)
}
