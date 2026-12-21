package handlers

import (
	"context"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/soow-sigma/cyclops/internal/coverage"
	"github.com/soow-sigma/cyclops/internal/server"
)

// CoverageReader serves the detection-coverage frontier (*coverage.Service).
type CoverageReader interface {
	Matrix(ctx context.Context, host string) ([]coverage.HostCoverage, error)
}

// coverageRouter is read-only: every authenticated role may look at it. The
// frontier is written only by the orchestrator when a verdict is recorded.
func (a *api) coverageRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		if len(host) > 253 {
			server.WriteError(w, http.StatusBadRequest, "invalid host")
			return
		}
		hosts, err := a.Coverage.Matrix(r.Context(), host)
		if err != nil {
			fail(w, r, err)
			return
		}
		server.WriteJSON(w, http.StatusOK, map[string]any{"hosts": hosts, "tactics": coverage.Tactics()})
	})
	return r
}
