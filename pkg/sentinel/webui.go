package sentinel

import (
	"embed"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
)

// webuiFS embeds the dashboard static files into the binary
//
//go:embed webui/index.html webui/styles.css webui/app.js
var webuiFS embed.FS

// webuiHandler serves the embedded dashboard
// The page itself is static and carries no secrets, the data endpoints keep their token requirement
func webuiHandler() http.HandlerFunc {
	sub, err := fs.Sub(webuiFS, "webui")
	if err != nil {
		// An embed failure is a build-time bug, the handler degrades to a plain 404
		return func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		}
	}

	return func(w http.ResponseWriter, r *http.Request) {
		// The dashboard must never be framed and must only talk to its own origin
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy",
			"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'")

		// Map the request path to an embedded file: / and /ui serve the page itself
		name := r.URL.Path
		switch {
		case name == "/" || name == "/ui" || name == "/ui/" || name == "/index.html":
			name = "index.html"
		case strings.HasPrefix(name, "/ui/"):
			name = strings.TrimPrefix(name, "/ui/")
		default:
			http.NotFound(w, r)
			return
		}

		f, err := sub.Open(name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()

		info, err := f.Stat()
		if err != nil || info.IsDir() {
			http.NotFound(w, r)
			return
		}
		contentType := mime.TypeByExtension(path.Ext(name))
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		// The dashboard is rebuilt with the binary, short caching avoids stale mixes
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeContent(w, r, name, info.ModTime(), f.(io.ReadSeeker))
	}
}
