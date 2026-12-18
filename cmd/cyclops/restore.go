package main

import (
	"context"
	"encoding/json"
	"log"

	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/storage"
)

type customLister interface {
	ListCatalogInjects(ctx context.Context) ([]storage.CatalogInject, error)
}

// restoreCustomInjects loads user-created injects into the catalog. Records that
// no longer validate are skipped (and logged), never loaded half-trusted: an
// approval only counts when the database says someone other than the creator
// approved it.
func restoreCustomInjects(ctx context.Context, cat *catalog.Catalog, st customLister) (int, error) {
	rows, err := st.ListCatalogInjects(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range rows {
		raw, err := json.Marshal(r.Spec)
		if err != nil {
			log.Printf("cyclops: skip custom inject %q: %v", r.ID, err)
			continue
		}
		var spec catalog.InjectSpec
		if err := json.Unmarshal(raw, &spec); err != nil {
			log.Printf("cyclops: skip custom inject %q: %v", r.ID, err)
			continue
		}
		spec.ID, spec.CreatedBy, spec.Approved, spec.ApprovedBy = r.ID, r.CreatedBy, false, ""
		if r.Approved && r.ApprovedBy != nil && *r.ApprovedBy != r.CreatedBy {
			spec.Approved, spec.ApprovedBy = true, *r.ApprovedBy
		}
		if err := cat.Restore(spec); err != nil {
			log.Printf("cyclops: skip custom inject %q: %v", r.ID, err)
			continue
		}
		n++
	}
	return n, nil
}
