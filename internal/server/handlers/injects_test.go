package handlers

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/soow-sigma/cyclops/internal/openaev"
	"github.com/soow-sigma/cyclops/internal/storage"
)

type fakeCatStore struct {
	inserted []storage.CatalogInject
	approved map[string]string
	deleted  []string
	err      error
}

func (f *fakeCatStore) InsertCatalogInject(_ context.Context, c *storage.CatalogInject) error {
	if f.err != nil {
		return f.err
	}
	f.inserted = append(f.inserted, *c)
	return nil
}
func (f *fakeCatStore) SetCatalogInjectApproval(_ context.Context, id string, ok bool, by string) error {
	if f.err != nil {
		return f.err
	}
	if f.approved == nil {
		f.approved = map[string]string{}
	}
	if ok {
		f.approved[id] = by
	} else {
		delete(f.approved, id)
	}
	return nil
}
func (f *fakeCatStore) DeleteCatalogInject(_ context.Context, id string) error {
	f.deleted = append(f.deleted, id)
	return f.err
}

type fakeContracts struct {
	known map[string]bool
	err   error
}

func (f *fakeContracts) ListContracts(context.Context) ([]openaev.Contract, error) {
	return []openaev.Contract{{ID: "c1", Label: "Enumerate", Executable: true}}, f.err
}
func (f *fakeContracts) ContractExists(_ context.Context, id string) (bool, error) {
	return f.known[id], f.err
}

const contractID = "6027c0a6-b6aa-5b8c-8d3d-acbb26a13b95"

func injectBody(id, extra string) string {
	return `{"id":"` + id + `","technique_id":"T1087.001","technique_name":"Local Account","tactic":"discovery","description":"Enumerate local accounts",` +
		`"expected_event_ids":["execve"],"detection_window_seconds":120,"blast_radius":"low","platform":"linux","injector_contract_id":"` + contractID + `"` + extra + `}`
}

func TestCreateInjectLifecycleAndFourEyes(t *testing.T) {
	r := newRig(t)
	rec := r.do("op", "POST", "/api/v1/catalog", injectBody("linux-enum", ""))
	want(t, rec, 201)
	d := decode(t, rec)
	if d["approved"] != false || d["source"] != "custom" || d["created_by"] != "op" || d["executable"] != true {
		t.Errorf("created = %v", d)
	}
	if strings.Contains(rec.Body.String(), contractID) {
		t.Error("contract id leaked to the client")
	}
	if len(r.cs.inserted) != 1 || r.cs.inserted[0].CreatedBy != "op" {
		t.Fatalf("inserted = %+v", r.cs.inserted)
	}
	// It cannot run yet.
	for _, in := range r.catApproved() {
		if in == "linux-enum" {
			t.Fatal("unapproved inject is offered")
		}
	}
	// creator is an operator: operators cannot approve at all; a reviewer can.
	want(t, r.do("op", "POST", "/api/v1/catalog/linux-enum/approve", ""), 403)
	rec = r.do("rev", "POST", "/api/v1/catalog/linux-enum/approve", "")
	want(t, rec, 200)
	if decode(t, rec)["approved_by"] != "rev" || r.cs.approved["linux-enum"] != "rev" {
		t.Errorf("approve = %s / %v", rec.Body, r.cs.approved)
	}
	want(t, r.do("rev", "POST", "/api/v1/catalog/linux-enum/revoke", ""), 200)
	if _, still := r.cs.approved["linux-enum"]; still {
		t.Error("revoke not persisted")
	}
	want(t, r.do("adm", "DELETE", "/api/v1/catalog/linux-enum", ""), 204)
	want(t, r.do("op", "DELETE", "/api/v1/catalog/linux-enum", ""), 403)
	if len(r.cs.deleted) != 1 {
		t.Errorf("deleted = %v", r.cs.deleted)
	}
	want(t, r.do("rev", "POST", "/api/v1/catalog/ghost/approve", ""), 404)
	want(t, r.do("adm", "DELETE", "/api/v1/catalog/ghost", ""), 404)
	want(t, r.do("rev", "POST", "/api/v1/catalog/psh-encodedcmd/revoke", ""), 409)
	want(t, r.do("adm", "DELETE", "/api/v1/catalog/psh-encodedcmd", ""), 409)
	if len(r.au.entries) < 4 {
		t.Errorf("audit entries = %d", len(r.au.entries))
	}
}

func (r *rig) catApproved() []string {
	var ids []string
	for _, i := range r.cat.ListApproved() {
		ids = append(ids, i.ID)
	}
	return ids
}

func TestCreateInjectSelfApprovalByAdminIsBlocked(t *testing.T) {
	r := newRig(t)
	want(t, r.do("adm", "POST", "/api/v1/catalog", injectBody("adm-made", "")), 201)
	want(t, r.do("adm", "POST", "/api/v1/catalog/adm-made/approve", ""), 403)
	if len(r.cs.approved) != 0 {
		t.Error("self approval reached the store")
	}
}

func TestCreateInjectValidationAndContractCheck(t *testing.T) {
	r := newRig(t)
	want(t, r.do("rev", "POST", "/api/v1/catalog", injectBody("by-reviewer", "")), 403)
	want(t, r.do("", "POST", "/api/v1/catalog", injectBody("anon", "")), 401)
	rec := r.do("op", "POST", "/api/v1/catalog", injectBody("Bad ID!", ""))
	want(t, rec, 400)
	if !strings.Contains(rec.Body.String(), "id must be") || strings.Contains(rec.Body.String(), "catalog:") {
		t.Errorf("body = %s", rec.Body)
	}
	want(t, r.do("op", "POST", "/api/v1/catalog", strings.Replace(injectBody("hi", ""), `"low"`, `"high"`, 1)), 400)
	want(t, r.do("op", "POST", "/api/v1/catalog", injectBody("with-cmd", `,"command":"rm -rf /"`)), 400) // unknown field: no free-form commands
	want(t, r.do("op", "POST", "/api/v1/catalog", strings.Replace(injectBody("x-unk", ""), contractID, "11111111-1111-1111-1111-111111111111", 1)), 400)
	want(t, r.do("op", "POST", "/api/v1/catalog", injectBody("psh-encodedcmd", "")), 409)
	want(t, r.do("op", "POST", "/api/v1/catalog", injectBody("dup-one", "")), 201)
	want(t, r.do("op", "POST", "/api/v1/catalog", injectBody("dup-one", "")), 409)
	if len(r.cs.inserted) != 1 {
		t.Errorf("inserted = %d", len(r.cs.inserted))
	}
	r.ct.err = errors.New("threatops down password=SECRET")
	rec = r.do("op", "POST", "/api/v1/catalog", injectBody("when-down", ""))
	want(t, rec, 500)
	if strings.Contains(rec.Body.String(), "SECRET") {
		t.Error("leak")
	}
}

func TestCreateInjectStoreFailureRollsBackMemory(t *testing.T) {
	r := newRig(t)
	r.cs.err = errors.New("db down")
	want(t, r.do("op", "POST", "/api/v1/catalog", injectBody("will-fail", "")), 500)
	want(t, r.do("op", "GET", "/api/v1/catalog/will-fail", ""), 404)
	r.cs.err = nil
	want(t, r.do("op", "POST", "/api/v1/catalog", injectBody("will-fail", "")), 201)
	r.cs.err = errors.New("db down")
	want(t, r.do("rev", "POST", "/api/v1/catalog/will-fail/approve", ""), 500)
	rec := r.do("op", "GET", "/api/v1/catalog/will-fail", "")
	if decode(t, rec)["approved"] != false {
		t.Error("failed persistence left the inject approved in memory")
	}
}

func TestContractsList(t *testing.T) {
	r := newRig(t)
	rec := r.do("op", "GET", "/api/v1/catalog/contracts", "")
	want(t, rec, 200)
	if items := decode(t, rec)["items"].([]any); len(items) != 1 {
		t.Errorf("items = %v", items)
	}
	r.ct.err = errors.New("down")
	want(t, r.do("op", "GET", "/api/v1/catalog/contracts", ""), 500)
	want(t, r.do("", "GET", "/api/v1/catalog/contracts", ""), 401)
}
