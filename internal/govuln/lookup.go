package govuln

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
)

// Source names the Go vulnerability database in records.
const Source = "the Go vulnerability database"

// indexEntry is one vulnerability in the database's index.
type indexEntry struct {
	ID      string   `json:"id"`
	Aliases []string `json:"aliases"`
}

// osvEntry is the part of an OSV entry a lookup reads.
type osvEntry struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases"`
	Affected []struct {
		Package struct {
			Name string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

// Lookup returns what the entries of the database at db that have one of
// ids, as their id or an alias, name: a record per module, without an
// installed version, with the entry's id and aliases.
func Lookup(db string, ids []string) ([]findings.Record, error) {
	var index []indexEntry
	if err := readJSON(filepath.Join(db, "index", "vulns.json"), &index); err != nil {
		return nil, fmt.Errorf("read the Go vulnerability database index: %w", err)
	}
	var out []findings.Record
	for _, e := range index {
		if !slices.Contains(ids, e.ID) && !slices.ContainsFunc(e.Aliases, func(a string) bool { return slices.Contains(ids, a) }) {
			continue
		}
		var entry osvEntry
		if err := readJSON(filepath.Join(db, "ID", e.ID+".json"), &entry); err != nil {
			return nil, fmt.Errorf("read %s from the Go vulnerability database: %w", e.ID, err)
		}
		out = append(out, entryRecords(entry)...)
	}
	return out, nil
}

// entryRecords turns each module an OSV entry names into a record.
func entryRecords(e osvEntry) []findings.Record {
	var out []findings.Record
	for _, a := range e.Affected {
		r := findings.Record{Source: Source}
		r.ID, r.Aliases, r.Package, r.Ecosystem = e.ID, e.Aliases, a.Package.Name, inventory.Go
		prefix := "v"
		if a.Package.Name == "stdlib" || a.Package.Name == "toolchain" {
			r.Ecosystem, prefix = inventory.GoStdlib, "go"
		}
		var ranges, fixes []string
		for _, rg := range a.Ranges {
			from := ""
			for _, ev := range rg.Events {
				switch {
				case ev["introduced"] != "":
					from = ev["introduced"]
				case ev["fixed"] != "":
					ranges = append(ranges, semverRange(prefix, from, "< "+prefix+ev["fixed"]))
					fixes = append(fixes, prefix+ev["fixed"])
					from = ""
				}
			}
			if from != "" {
				ranges = append(ranges, semverRange(prefix, from, ""))
			}
		}
		r.Range = strings.Join(ranges, " || ")
		if len(fixes) > 0 {
			r.FixState, r.FixedIn = findings.FixAvailable, strings.Join(fixes, ", ")
		}
		out = append(out, r)
	}
	return out
}

// semverRange writes one OSV range: from the version that introduced the
// vulnerability, "0" for the first, up to the bound.
func semverRange(prefix, introduced, upper string) string {
	var parts []string
	if introduced != "" && introduced != "0" {
		parts = append(parts, ">= "+prefix+introduced)
	}
	if upper != "" {
		parts = append(parts, upper)
	}
	if len(parts) == 0 {
		return "every version"
	}
	return strings.Join(parts, ", ")
}
