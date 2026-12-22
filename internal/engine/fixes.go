package engine

import (
	"encoding/json"
	"fmt"
	"slices"

	v6 "github.com/anchore/grype/grype/db/v6"

	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/releases"
)

// Fixes lists every npm, Python and Go package of the database with the
// versions its advisories name as fixes.
func (d *DB) Fixes() ([]releases.Fix, error) {
	db, err := d.rawDB()
	if err != nil {
		return nil, err
	}
	ecosystems := map[string]string{"npm": inventory.NPM, "python": inventory.Python, "go-module": inventory.Go}
	var rows []struct{ Ecosystem, Name, Value string }
	if err := db.Raw(`SELECT p.ecosystem, p.name, b.value FROM packages p
		JOIN affected_package_handles a ON a.package_id = p.id JOIN blobs b ON b.id = a.blob_id
		WHERE p.ecosystem IN ('npm', 'python', 'go-module') AND b.value LIKE '%"state":"fixed"%'`).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("list fixes in the Grype database: %w", err)
	}
	at := map[[2]string]int{}
	var out []releases.Fix
	for _, r := range rows {
		var blob v6.PackageBlob
		if err := json.Unmarshal([]byte(r.Value), &blob); err != nil {
			return nil, fmt.Errorf("read the advisories of %s: %w", r.Name, err)
		}
		k := [2]string{r.Ecosystem, r.Name}
		i, ok := at[k]
		if !ok {
			i = len(out)
			at[k] = i
			out = append(out, releases.Fix{Ecosystem: ecosystems[r.Ecosystem], Package: r.Name})
		}
		for _, rg := range blob.Ranges {
			if rg.Fix != nil && rg.Fix.State == v6.FixedStatus && rg.Fix.Version != "" && !slices.Contains(out[i].Versions, rg.Fix.Version) {
				out[i].Versions = append(out[i].Versions, rg.Fix.Version)
			}
		}
	}
	return out, nil
}
