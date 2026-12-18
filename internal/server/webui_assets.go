package server

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"sync"
)

// webUI serves the exported SPA with lazy gzip, ETag per file, immutable
// caching for hashed Next.js assets and no-cache for HTML.
type webUI struct {
	fsys  fs.FS
	mu    sync.RWMutex
	cache map[string]*asset
}

type asset struct {
	raw, gz []byte
	etag    string
	ctype   string
}

const maxAssetSize = 32 << 20

func newWebUI(f fs.FS) *webUI { return &webUI{fsys: f, cache: map[string]*asset{}} }

func (u *webUI) load(name string) *asset {
	u.mu.RLock()
	a, ok := u.cache[name]
	u.mu.RUnlock()
	if ok {
		return a
	}
	f, err := u.fsys.Open(name)
	if err != nil {
		return nil
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() || st.Size() > maxAssetSize {
		return nil
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(f); err != nil {
		return nil
	}
	sum := sha256.Sum256(buf.Bytes())
	a = &asset{raw: buf.Bytes(), etag: `"` + hex.EncodeToString(sum[:8]) + `"`}
	a.ctype = mime.TypeByExtension(path.Ext(name))
	if a.ctype == "" {
		a.ctype = http.DetectContentType(a.raw)
	}
	if compressible(a.ctype) && len(a.raw) > 512 {
		var g bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&g, gzip.BestCompression)
		_, _ = zw.Write(a.raw)
		if zw.Close() == nil && g.Len() < len(a.raw) {
			a.gz = g.Bytes()
		}
	}
	u.mu.Lock()
	u.cache[name] = a
	u.mu.Unlock()
	return a
}

func compressible(ct string) bool {
	return strings.HasPrefix(ct, "text/") || strings.Contains(ct, "javascript") ||
		strings.Contains(ct, "json") || strings.Contains(ct, "svg") || strings.Contains(ct, "xml")
}

// serve answers a GET/HEAD for a path outside /api. Unknown paths without a
// file extension fall back to index.html (client-side routing); unknown paths
// with an extension, and anything under /api/, are real 404s.
func (u *webUI) serve(w http.ResponseWriter, r *http.Request) {
	p := path.Clean("/" + r.URL.Path)
	if p == "/api" || strings.HasPrefix(p, "/api/") {
		WriteError(w, http.StatusNotFound, "not found")
		return
	}
	if u.fsys == nil {
		http.Error(w, "UI not built", http.StatusServiceUnavailable)
		return
	}
	name := strings.TrimPrefix(p, "/")
	if name == "" {
		name = "index.html"
	}
	a := u.load(name)
	if a == nil && !strings.Contains(path.Base(name), ".") {
		for _, cand := range []string{name + ".html", path.Join(name, "index.html"), "index.html"} {
			if a = u.load(cand); a != nil {
				name = cand
				break
			}
		}
	}
	if a == nil {
		if path.Base(name) == "index.html" || !strings.Contains(path.Base(name), ".") {
			http.Error(w, "UI not built", http.StatusServiceUnavailable)
			return
		}
		http.NotFound(w, r)
		return
	}
	h := w.Header()
	h.Set("Content-Type", a.ctype)
	h.Set("ETag", a.etag)
	h.Set("Vary", "Accept-Encoding")
	if strings.HasPrefix(name, "_next/static/") {
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		h.Set("Cache-Control", "no-cache")
	}
	if r.Header.Get("If-None-Match") == a.etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	body := a.raw
	if a.gz != nil && acceptsGzip(r) {
		h.Set("Content-Encoding", "gzip")
		body = a.gz
	}
	h.Set("Content-Length", itoa(len(body)))
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}

func acceptsGzip(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		if strings.TrimSpace(strings.SplitN(part, ";", 2)[0]) == "gzip" {
			return true
		}
	}
	return false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
