// Command sbom prints a CycloneDX 1.5 JSON software bill of materials for the
// Go module graph of the current directory. It records module names, versions,
// purls and dependency edges — no source, secrets or environment.
//
// Usage: go run ./cmd/sbom > sbom.cdx.json   (or: make sbom)
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

type module struct {
	Path     string  `json:"Path"`
	Version  string  `json:"Version"`
	Main     bool    `json:"Main"`
	Indirect bool    `json:"Indirect"`
	Replace  *module `json:"Replace"`
	Error    *struct {
		Err string `json:"Err"`
	} `json:"Error"`
}

type component struct {
	Type       string     `json:"type"`
	Name       string     `json:"name"`
	Version    string     `json:"version,omitempty"`
	PURL       string     `json:"purl,omitempty"`
	Properties []property `json:"properties,omitempty"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type document struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber"`
	Version      int          `json:"version"`
	Metadata     metadata     `json:"metadata"`
	Components   []component  `json:"components"`
	Dependencies []dependency `json:"dependencies"`
}

type metadata struct {
	Timestamp string    `json:"timestamp"`
	Tools     []tool    `json:"tools"`
	Component component `json:"component"`
}

type tool struct {
	Vendor string `json:"vendor"`
	Name   string `json:"name"`
}

func ref(m module) string {
	if m.Replace != nil {
		m = *m.Replace
	}
	if m.Version == "" {
		return m.Path
	}
	return m.Path + "@" + m.Version
}

func goPURL(m module) string {
	if m.Replace != nil {
		m = *m.Replace
	}
	p := "pkg:golang/" + strings.ReplaceAll(m.Path, " ", "%20")
	if m.Version != "" {
		p += "@" + m.Version
	}
	return p
}

// build converts `go list -m -json all` plus `go mod graph` output into a
// CycloneDX document.
func build(moduleJSON, graph []byte, now time.Time) (*document, error) {
	dec := json.NewDecoder(bytes.NewReader(moduleJSON))
	var mods []module
	for {
		var m module
		err := dec.Decode(&m)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("decode go list output: %w", err)
		}
		if m.Error != nil {
			return nil, fmt.Errorf("module %s: %s", m.Path, m.Error.Err)
		}
		mods = append(mods, m)
	}
	if len(mods) == 0 {
		return nil, errors.New("no modules found")
	}
	sort.Slice(mods, func(i, j int) bool { return ref(mods[i]) < ref(mods[j]) })

	doc := &document{
		BOMFormat: "CycloneDX", SpecVersion: "1.5", Version: 1,
		Metadata: metadata{Timestamp: now.UTC().Format(time.RFC3339),
			Tools: []tool{{Vendor: "CyclOps", Name: "cyclops-sbom"}}},
		Components: []component{}, Dependencies: []dependency{},
	}
	known := map[string]bool{}
	rootRef := ""
	for _, m := range mods {
		if m.Main {
			rootRef = m.Path
			doc.Metadata.Component = component{Type: "application", Name: m.Path}
			continue
		}
		r := ref(m)
		if known[r] {
			continue
		}
		known[r] = true
		c := component{Type: "library", Name: r, Version: m.Version, PURL: goPURL(m)}
		if i := strings.LastIndex(r, "@"); i >= 0 {
			c.Name = r[:i]
			c.Version = r[i+1:]
		} else {
			c.Name = r
			c.Version = ""
		}
		if m.Indirect {
			c.Properties = append(c.Properties, property{Name: "cyclops:indirect", Value: "true"})
		}
		if m.Replace != nil {
			c.Properties = append(c.Properties, property{Name: "cyclops:replaces", Value: moduleRef(m)})
		}
		doc.Components = append(doc.Components, c)
	}
	sort.Slice(doc.Components, func(i, j int) bool {
		if doc.Components[i].Name != doc.Components[j].Name {
			return doc.Components[i].Name < doc.Components[j].Name
		}
		return doc.Components[i].Version < doc.Components[j].Version
	})

	deps := map[string]map[string]bool{}
	// go mod graph lines: "<from> <to>" where each side is path@version
	sc := bufio.NewScanner(bytes.NewReader(graph))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 2 {
			continue
		}
		from, to := fields[0], fields[1]
		if from == "" || to == "" {
			continue
		}
		if from == "github.com/soow-sigma/cyclops" || strings.HasPrefix(from, "github.com/soow-sigma/cyclops@") {
			// Graph uses path@version for non-main roots; normalise to root name.
			if rootRef == "" {
				rootRef = "github.com/soow-sigma/cyclops"
			}
			from = rootRef
		}
		if deps[from] == nil {
			deps[from] = map[string]bool{}
		}
		deps[from][to] = true
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read module graph: %w", err)
	}
	refs := map[string]bool{}
	for r := range deps {
		refs[r] = true
		for to := range deps[r] {
			refs[to] = true
		}
	}
	refs[rootRef] = true
	for r := range refs {
		if r == "" {
			continue
		}
		d := dependency{Ref: r, DependsOn: []string{}}
		for to := range deps[r] {
			d.DependsOn = append(d.DependsOn, to)
		}
		sort.Strings(d.DependsOn)
		doc.Dependencies = append(doc.Dependencies, d)
	}
	sort.Slice(doc.Dependencies, func(i, j int) bool { return doc.Dependencies[i].Ref < doc.Dependencies[j].Ref })
	if rootRef != "" {
		doc.Metadata.Component.Name = rootRef
	}
	// Serial number is a stable UUID derived from the module inventory (not
	// random), so re-running against the same lock file reproduces it.
	var key strings.Builder
	key.WriteString("cyclops.sbom:" + rootRef)
	for _, c := range doc.Components {
		key.WriteString("|" + c.Name + "@" + c.Version)
	}
	doc.SerialNumber = "urn:uuid:" + uuid.NewSHA1(uuid.NameSpaceURL, []byte(key.String())).String()
	return doc, nil
}

// moduleRef is the original module@version before replacement, for provenance.
func moduleRef(m module) string {
	if m.Version == "" {
		return m.Path
	}
	return m.Path + "@" + m.Version
}

func run(dir string, w io.Writer) error {
	list := exec.Command("go", "list", "-m", "-json", "all")
	list.Dir = dir
	mods, err := list.Output()
	if err != nil {
		return fmt.Errorf("go list -m all: %w", err)
	}
	graphCmd := exec.Command("go", "mod", "graph")
	graphCmd.Dir = dir
	graph, err := graphCmd.Output()
	if err != nil {
		return fmt.Errorf("go mod graph: %w", err)
	}
	now := time.Now()
	if s := strings.TrimSpace(os.Getenv("SOURCE_DATE_EPOCH")); s != "" {
		if sec, err := strconv.ParseInt(s, 10, 64); err == nil {
			now = time.Unix(sec, 0).UTC()
		}
	}
	doc, err := build(mods, graph, now)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func main() {
	flag.Parse()
	if err := run(".", os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "sbom:", err)
		os.Exit(1)
	}
}
