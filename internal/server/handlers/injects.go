package handlers

import (
	"context"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/openaev"
	"github.com/soow-sigma/cyclops/internal/server"
	"github.com/soow-sigma/cyclops/internal/storage"
)

// CatalogStore persists custom injects (*storage.Store).
type CatalogStore interface {
	InsertCatalogInject(ctx context.Context, c *storage.CatalogInject) error
	SetCatalogInjectApproval(ctx context.Context, id string, approved bool, by string) error
	DeleteCatalogInject(ctx context.Context, id string) error
}

// Contracts is the ThreatOps contract directory (*openaev.Client).
type Contracts interface {
	ListContracts(ctx context.Context) ([]openaev.Contract, error)
	ContractExists(ctx context.Context, id string) (bool, error)
}

type createInjectReq struct {
	ID                     string   `json:"id"`
	TechniqueID            string   `json:"technique_id"`
	TechniqueName          string   `json:"technique_name"`
	Tactic                 string   `json:"tactic"`
	Description            string   `json:"description"`
	DataSources            []string `json:"data_sources"`
	ExpectedEventIDs       []string `json:"expected_event_ids"`
	DetectionWindowSeconds int      `json:"detection_window_seconds"`
	BlastRadius            string   `json:"blast_radius"`
	InjectorContractID     string   `json:"injector_contract_id"`
	Platform               string   `json:"platform"`
}

func (a *api) listContracts(w http.ResponseWriter, r *http.Request) {
	cs, err := a.Contracts.ListContracts(r.Context())
	if err != nil {
		fail(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, map[string]any{"items": cs})
}

func (a *api) createInject(w http.ResponseWriter, r *http.Request) {
	var req createInjectReq
	if !server.DecodeJSON(w, r, &req) {
		return
	}
	who := principal(r).Username
	spec := catalog.InjectSpec{ID: req.ID, TechniqueID: req.TechniqueID, TechniqueName: req.TechniqueName, Tactic: req.Tactic,
		Description: req.Description, DataSources: req.DataSources, ExpectedEventIDs: req.ExpectedEventIDs,
		DetectionWindowSeconds: req.DetectionWindowSeconds, BlastRadius: req.BlastRadius, CostEstimate: "low",
		SigmaTemplate: req.TechniqueID, InjectorContractID: req.InjectorContractID, Platform: req.Platform}
	if i := len(spec.SigmaTemplate); i > 5 { // template family is the base technique (T1059.001 -> T1059)
		spec.SigmaTemplate = spec.SigmaTemplate[:5]
	}
	// Validate before touching ThreatOps or the database.
	if err := catalog.CheckCustom(spec); err != nil {
		server.WriteError(w, http.StatusBadRequest, validationText(err))
		return
	}
	if spec.InjectorContractID != "" && a.Contracts != nil {
		ok, err := a.Contracts.ContractExists(r.Context(), spec.InjectorContractID)
		if err != nil {
			fail(w, r, err)
			return
		}
		if !ok {
			server.WriteError(w, http.StatusBadRequest, "injector_contract_id does not exist in ThreatOps")
			return
		}
	}
	created, err := a.Catalog.AddCustom(spec, who)
	switch {
	case errors.Is(err, catalog.ErrDuplicate):
		server.WriteError(w, http.StatusConflict, "an inject with this id already exists")
		return
	case errors.Is(err, catalog.ErrInvalid):
		server.WriteError(w, http.StatusBadRequest, validationText(err))
		return
	case err != nil:
		fail(w, r, err)
		return
	}
	if err := a.CatalogStore.InsertCatalogInject(r.Context(), &storage.CatalogInject{ID: created.ID, CreatedBy: who, Spec: specMap(*created)}); err != nil {
		_ = a.Catalog.RemoveCustom(created.ID) // keep memory and database consistent
		fail(w, r, err)
		return
	}
	a.audit(r, "inject", created.ID, "inject_created", map[string]any{"technique_id": created.TechniqueID, "blast_radius": created.BlastRadius, "executable": created.InjectorContractID != ""})
	server.WriteJSON(w, http.StatusCreated, toInject(*created))
}

func (a *api) approveInject(approve bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		who := principal(r).Username
		got, err := a.Catalog.SetApproval(id, approve, who)
		switch {
		case errors.Is(err, catalog.ErrNotFound):
			server.WriteError(w, http.StatusNotFound, "not found")
			return
		case errors.Is(err, catalog.ErrNotCustom):
			server.WriteError(w, http.StatusConflict, "only custom injects can be approved or revoked here")
			return
		case errors.Is(err, catalog.ErrInvalid):
			server.WriteError(w, http.StatusForbidden, "you cannot approve an inject you created")
			return
		case err != nil:
			fail(w, r, err)
			return
		}
		if err := a.CatalogStore.SetCatalogInjectApproval(r.Context(), id, approve, who); err != nil {
			// roll the in-memory state back to the safe side
			_, _ = a.Catalog.SetApproval(id, false, who)
			fail(w, r, err)
			return
		}
		action := "inject_approved"
		if !approve {
			action = "inject_revoked"
		}
		a.audit(r, "inject", id, action, nil)
		server.WriteJSON(w, http.StatusOK, toInject(*got))
	}
}

func (a *api) deleteInject(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	switch err := a.Catalog.RemoveCustom(id); {
	case errors.Is(err, catalog.ErrNotFound):
		server.WriteError(w, http.StatusNotFound, "not found")
		return
	case errors.Is(err, catalog.ErrNotCustom):
		server.WriteError(w, http.StatusConflict, "only custom injects can be deleted")
		return
	case err != nil:
		fail(w, r, err)
		return
	}
	if err := a.CatalogStore.DeleteCatalogInject(r.Context(), id); err != nil && !errors.Is(err, storage.ErrNotFound) {
		fail(w, r, err)
		return
	}
	a.audit(r, "inject", id, "inject_deleted", nil)
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) audit(r *http.Request, entity, id, action string, payload map[string]any) {
	if a.Audit == nil {
		return
	}
	_, _ = a.Audit.Log(r.Context(), entity, id, action, principal(r).Username, payload)
}

// validationText exposes the validation message of a catalog.ErrInvalid; those
// messages are produced by this codebase and contain no internal detail.
func validationText(err error) string {
	msg := err.Error()
	const p = "catalog: invalid inject: "
	if len(msg) > len(p) && msg[:len(p)] == p {
		return msg[len(p):]
	}
	return "invalid inject"
}

func specMap(s catalog.InjectSpec) map[string]any {
	return map[string]any{
		"ID": s.ID, "TechniqueID": s.TechniqueID, "TechniqueName": s.TechniqueName, "Tactic": s.Tactic,
		"Description": s.Description, "DataSources": s.DataSources, "ExpectedEventIDs": s.ExpectedEventIDs,
		"DetectionWindowSeconds": s.DetectionWindowSeconds, "BlastRadius": s.BlastRadius, "CostEstimate": s.CostEstimate,
		"SigmaTemplate": s.SigmaTemplate, "Platform": s.Platform, "InjectorContractID": s.InjectorContractID,
	}
}
