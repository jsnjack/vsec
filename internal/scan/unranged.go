package scan

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/jsnjack/vsec/internal/fedora"
	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
)

// unranged returns a record that decides nothing for each CVE that a
// distribution names for software of u that NVD's data alone is matched
// against, such as an nginx inside a third-party RPM, and that NVD gives no
// versions for yet. Without it a lookup of the CVE would say that no data
// names it for a package u ships, which reads as not affected.
func (d *Data) unranged(ctx context.Context, u unit) ([]findings.Record, error) {
	var pkgs []inventory.Package
	for _, p := range u.Packages {
		if (p.Ecosystem == inventory.Binary || p.Ecosystem == inventory.Other) && p.RPM == "" {
			pkgs = append(pkgs, p)
		}
	}
	for _, p := range u.ThirdParty.Packages() {
		if len(p.CPEs) > 0 {
			pkgs = append(pkgs, p)
		}
	}
	if len(pkgs) == 0 {
		return nil, nil
	}
	var names []string
	for _, p := range pkgs {
		names = append(names, p.Name)
	}
	named, err := d.Grype.Unranged(names)
	if err != nil {
		return nil, err
	}
	var out []findings.Record
	for _, p := range pkgs {
		byID := map[string][]findings.Record{}
		var ids []string
		for _, r := range named[p.Name] {
			if !d.Evidence([]string{r.ID}) {
				continue
			}
			if byID[r.ID] == nil {
				ids = append(ids, r.ID)
			}
			byID[r.ID] = append(byID[r.ID], r)
		}
		// Grype's copy of Fedora's data has no updates in testing.
		own, err := d.Fedora.Fixes(ctx, ids)
		if err != nil {
			return nil, err
		}
		for _, r := range own {
			if r.Package == p.Name {
				byID[r.ID] = append(byID[r.ID], r)
			}
		}
		for _, id := range ids {
			r := findings.Record{Source: "NVD", Undecided: true, Note: unrangedNote(p, byID[id])}
			r.ID, r.Ecosystem, r.Package, r.Version, r.Paths, r.Location = id, p.Ecosystem, p.Name, p.Version, p.Paths, u.Location
			r.RPM = p.RPM
			out = append(out, r)
		}
	}
	return out, nil
}

// unrangedNote says why nothing decides whether p is affected, and the
// newest version that the distributions' records rs fixed the same software
// in, with who did: a hint, as a distribution also fixes older versions with
// patches.
func unrangedNote(p inventory.Package, rs []findings.Record) string {
	note := "gives no versions of " + p.Name
	if p.RPM != "" {
		note += ", here inside the RPM " + p.RPM + ","
	}
	note += " for it yet, so vsec cannot tell whether this version is affected"
	newest := ""
	var stable, testing []string
	for _, r := range rs {
		v := upstreamPart(strings.TrimPrefix(r.Range, "< "))
		if (r.FixState != findings.FixAvailable && r.FixInTesting == "") || v == "" {
			continue
		}
		switch c := fedora.CompareEVR(fedora.EVR{Version: v}, fedora.EVR{Version: newest}); {
		case newest != "" && c < 0:
			continue
		case newest == "" || c > 0:
			newest, stable, testing = v, nil, nil
		}
		if source, ok := strings.CutSuffix(r.Source, " testing"); ok {
			testing = append(testing, source)
		} else if source := strings.TrimSuffix(r.Source, " updates"); !slices.Contains(stable, source) {
			stable = append(stable, source)
		}
	}
	if newest == "" {
		return note
	}
	slices.Sort(stable)
	// A rolling release has no number: "Alpine" is its edge, beside Alpine 3.
	all := slices.Clone(stable)
	stable = slices.DeleteFunc(stable, func(s string) bool {
		return slices.ContainsFunc(all, func(o string) bool { return strings.HasPrefix(o, s+" ") })
	})
	for i := range testing {
		testing[i] += " (in testing)"
	}
	return fmt.Sprintf("%s; the newest version a distribution fixed it in is %s: %s", note, newest, strings.Join(append(stable, testing...), ", "))
}

// upstreamPart returns the upstream version of a distribution's package
// version: 1.30.9 of 1:1.30.9-2.fc44 and of 1.30.9-r0.
func upstreamPart(v string) string {
	if _, rest, ok := strings.Cut(v, ":"); ok {
		v = rest
	}
	if i := strings.LastIndex(v, "-"); i > 0 {
		v = v[:i]
	}
	return v
}
