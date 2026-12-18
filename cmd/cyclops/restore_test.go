package main

import (
	"context"
	"errors"
	"testing"

	"github.com/soow-sigma/cyclops/internal/catalog"
	"github.com/soow-sigma/cyclops/internal/storage"
)

type fakeLister struct {
	rows []storage.CatalogInject
	err  error
}

func (f fakeLister) ListCatalogInjects(context.Context) ([]storage.CatalogInject, error) {
	return f.rows, f.err
}

func TestRestoreCustomInjects(t *testing.T) {
	cat, err := catalog.Load("../../catalog/injects.yaml")
	if err != nil {
		t.Fatal(err)
	}
	spec := func(id, blast string) map[string]any {
		return map[string]any{"ID": id, "TechniqueID": "T1087.001", "TechniqueName": "Local Account", "Tactic": "discovery",
			"BlastRadius": blast, "CostEstimate": "low", "DetectionWindowSeconds": 120, "ExpectedEventIDs": []string{"execve"}}
	}
	bob, alice := "bob", "alice"
	n, err := restoreCustomInjects(context.Background(), cat, fakeLister{rows: []storage.CatalogInject{
		{ID: "ok-approved", Spec: spec("ok-approved", "low"), CreatedBy: "alice", Approved: true, ApprovedBy: &bob},
		{ID: "ok-pending", Spec: spec("ok-pending", "low"), CreatedBy: "alice"},
		{ID: "self-approved", Spec: spec("self-approved", "low"), CreatedBy: "alice", Approved: true, ApprovedBy: &alice},
		{ID: "no-approver", Spec: spec("no-approver", "low"), CreatedBy: "alice", Approved: true},
		{ID: "high-one", Spec: spec("high-one", "high"), CreatedBy: "alice", Approved: true, ApprovedBy: &bob},
		{ID: "broken", Spec: map[string]any{"ID": "broken"}, CreatedBy: "alice"},
		{ID: "bad-types", Spec: map[string]any{"ID": "bad-types", "DetectionWindowSeconds": "x"}, CreatedBy: "alice"},
	}})
	if err != nil || n != 4 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	for id, want := range map[string]bool{"ok-approved": true, "ok-pending": false, "self-approved": false, "no-approver": false} {
		got, err := cat.Get(id)
		if err != nil || got.Approved != want {
			t.Errorf("%s: %+v %v (want approved=%v)", id, got, err, want)
		}
	}
	if _, err := cat.Get("high-one"); err == nil {
		t.Error("high blast custom inject was loaded")
	}
	if _, err := restoreCustomInjects(context.Background(), cat, fakeLister{err: errors.New("db")}); err == nil {
		t.Error("error swallowed")
	}
}
