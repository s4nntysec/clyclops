// Package web embeds the statically exported Next.js UI (web/out) into the
// Go binary. The directory always exists (it holds a .gitkeep) so the backend
// builds before the frontend does; the server then answers 503 for the UI.
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:out
var embedded embed.FS

// Assets returns the exported UI rooted at web/out.
func Assets() fs.FS {
	sub, err := fs.Sub(embedded, "out")
	if err != nil { // cannot happen: "out" is embedded above
		panic(err)
	}
	return sub
}
