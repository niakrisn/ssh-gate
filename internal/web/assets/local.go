// Package assets contains the built-in panel files, with no external requests.
package assets

import (
	"embed"
	"net/http"
	"strings"
)

//go:embed local/*
var local embed.FS

func Local() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Path
		if name == "/" {
			name = "/index.html"
		}
		File(w, r, local, "local"+name)
	})
}

// File serves a single embedded file. No redirects or directory listings.
func File(w http.ResponseWriter, r *http.Request, fs embed.FS, name string) {
	data, err := fs.ReadFile(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	contentType := "text/html"
	switch {
	case strings.HasSuffix(name, ".css"):
		contentType = "text/css"
	case strings.HasSuffix(name, ".js"):
		contentType = "text/javascript"
	}
	w.Header().Set("Content-Type", contentType+"; charset=utf-8")
	_, _ = w.Write(data)
}
