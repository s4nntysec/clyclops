package handlers

import (
	"context"
	"encoding/json"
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
	// Portable STIX 2.1 export for CTI/OpenCTI ingestion. It carries x_cyclops_*
	// properties and notes on ATT&CK attack patterns rather than a version-
	// specific OpenCTI security-coverage object.
	r.Get("/export", func(w http.ResponseWriter, r *http.Request) {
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
		bundle := coverage.ExportSTIX(hosts, a.Now())
		w.Header().Set("Content-Type", "application/stix+json;version=2.1")
		w.Header().Set("Content-Disposition", `attachment; filename="cyclops-coverage-stix.json"`)
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(bundle)
	})
	return r
}
