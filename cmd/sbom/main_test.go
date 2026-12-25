package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestBuildProducesCycloneDXInventoryAndEdges(t *testing.T) {
	mods := `{"Path":"github.com/soow-sigma/cyclops","Main":true}
{"Path":"github.com/a/dep","Version":"v1.2.3"}
{"Path":"github.com/b/old","Version":"v0.1.0","Replace":{"Path":"github.com/b/new","Version":"v0.2.0"}}
{"Path":"github.com/c/indirect","Version":"v2.0.0","Indirect":true}`
	graph := `github.com/soow-sigma/cyclops@ github.com/a/dep@v1.2.3
github.com/soow-sigma/cyclops@ github.com/b/old@v0.1.0
github.com/soow-sigma/cyclops@ github.com/c/indirect@v2.0.0
github.com/a/dep@v1.2.3 github.com/c/indirect@v2.0.0
`
	ts := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	doc, err := build([]byte(mods), []byte(graph), ts)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(doc.SerialNumber, "urn:uuid:") || doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.5" || doc.Version != 1 ||
		doc.Metadata.Timestamp != "2026-12-25T12:00:00Z" || doc.Metadata.Component.Name != "github.com/soow-sigma/cyclops" {
		t.Errorf("header = %+v", doc)
	}
	if len(doc.Components) != 3 {
		t.Fatalf("components = %+v", doc.Components)
	}
	byName := map[string]component{}
	for _, c := range doc.Components {
		byName[c.Name] = c
		if c.PURL == "" || !strings.HasPrefix(c.PURL, "pkg:golang/") {
			t.Errorf("bad purl: %+v", c)
		}
	}
	if c := byName["github.com/a/dep"]; c.Version != "v1.2.3" || c.PURL != "pkg:golang/github.com/a/dep@v1.2.3" {
		t.Errorf("dep = %+v", c)
	}
	if c := byName["github.com/b/new"]; c.Version != "v0.2.0" || len(c.Properties) < 1 || c.Properties[0].Name != "cyclops:replaces" || c.Properties[0].Value != "github.com/b/old@v0.1.0" {
		t.Errorf("replacement = %+v", c)
	}
	if c := byName["github.com/c/indirect"]; len(c.Properties) != 1 || c.Properties[0].Name != "cyclops:indirect" {
		t.Errorf("indirect = %+v", c)
	}
	root := doc.Dependencies[1] // github.com/soow-sigma/cyclops sorts after github.com/a/dep
	for _, d := range doc.Dependencies {
		if d.Ref == doc.Metadata.Component.Name {
			root = d
		}
	}
	if root.Ref != doc.Metadata.Component.Name || len(root.DependsOn) != 3 {
		t.Errorf("root deps = %+v (all=%+v)", root, doc.Dependencies)
	}
	var dep dependency
	for _, d := range doc.Dependencies {
		if d.Ref == "github.com/a/dep@v1.2.3" {
			dep = d
		}
	}
	if len(dep.DependsOn) != 1 || dep.DependsOn[0] != "github.com/c/indirect@v2.0.0" {
		t.Errorf("transitive = %+v", dep)
	}
	doc2, _ := build([]byte(mods), []byte(graph), ts.Add(time.Hour))
	if doc2.SerialNumber != doc.SerialNumber {
		t.Errorf("serial number not deterministic: %q vs %q", doc.SerialNumber, doc2.SerialNumber)
	}
	b, _ := json.Marshal(doc)
	if !strings.Contains(string(b), `"specVersion":"1.5"`) {
		t.Errorf("json = %s", b)
	}
}

func TestBuildRejectsBadOrEmptyInput(t *testing.T) {
	if _, err := build(nil, nil, time.Now()); err == nil {
		t.Error("empty accepted")
	}
	if _, err := build([]byte(`{"Path":"x","Error":{"Err":"network down"}}`), nil, time.Now()); err == nil || !strings.Contains(err.Error(), "network down") {
		t.Errorf("module error = %v", err)
	}
	if _, err := build([]byte(`not json`), nil, time.Now()); err == nil {
		t.Error("bad json accepted")
	}
}
