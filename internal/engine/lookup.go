package engine

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/vulnerability"
	"gorm.io/gorm"

	"github.com/jsnjack/vsec/internal/findings"
)

// Known is what the Grype database holds about one vulnerability, whatever
// a target holds.
type Known struct {
	// IDs are the ids looked up and the aliases their records give, sorted.
	IDs []string
	// Found is set when a record has one of the ids.
	Found bool
	// Status is the CVE record's state when it is not active:
	// findings.StatusRejected, StatusDisputed or StatusAnalyzing.
	Status string
	// Named are the records that name a package or a CPE, without an
	// installed version: Package is the CPE's vendor and product for a CPE.
	Named []findings.Record
}

// Lookup returns what the database holds about the vulnerability that ids
// name, and adds the aliases its records give. A record that names more than
// one CVE, such as a distribution's advisory, joins no ids: it fixes several
// vulnerabilities, and following its aliases would make them one.
func (d *DB) Lookup(ids []string) (Known, error) {
	var k Known
	have := map[string]bool{}
	queue := slices.Clone(ids)
	add := func(more ...string) {
		if findings.CVECount(more) > 1 {
			return
		}
		for _, id := range more {
			if id != "" && !have[id] {
				queue = append(queue, id)
			}
		}
	}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if have[id] {
			continue
		}
		have[id] = true
		handles, err := d.reader.GetVulnerabilities(&v6.VulnerabilitySpecifier{Name: id}, &v6.GetVulnerabilityOptions{Preload: true})
		if err != nil {
			return k, fmt.Errorf("look up %s: %w", id, err)
		}
		listing, err := d.aliasedBy(id)
		if err != nil {
			return k, err
		}
		for _, name := range listing {
			k.Found = true
			add(id, name)
		}
		for _, h := range handles {
			k.Found = true
			if h.ProviderID == "nvd" && strings.EqualFold(h.Name, id) {
				k.Status = recordStatus(string(h.Status))
			}
			if h.BlobValue != nil {
				add(append([]string{h.Name}, h.BlobValue.Aliases...)...)
			}
		}
		named, err := d.named(id)
		if err != nil {
			return k, err
		}
		for _, r := range named {
			k.Found = true
			add(append([]string{r.ID}, r.Aliases...)...)
			k.Named = append(k.Named, r)
		}
	}
	for id := range have {
		k.IDs = append(k.IDs, id)
	}
	slices.Sort(k.IDs)
	return k, nil
}

// aliasedBy returns the records that list id as an alias, such as a GitHub
// advisory that names its CVE. Grype's own lookup with aliases joins every
// record to the aliases and took minutes; the aliases table alone is read in
// milliseconds.
func (d *DB) aliasedBy(id string) ([]string, error) {
	g, ok := d.reader.(interface{ GetDB() *gorm.DB })
	if !ok {
		return nil, errors.New("the Grype database gives no access to its aliases")
	}
	var names []string
	if err := g.GetDB().Raw("SELECT name FROM vulnerability_aliases WHERE alias = ? COLLATE NOCASE", id).Scan(&names).Error; err != nil {
		return nil, fmt.Errorf("look up the aliases of %s: %w", id, err)
	}
	return names, nil
}

// named returns the records of id that name a package, of any
// distribution or language, or a CPE. Grype's provider searches the packages
// of one distribution, or of none, so they are read from the database
// directly.
func (d *DB) named(id string) ([]findings.Record, error) {
	vulns := v6.VulnerabilitySpecifiers{{Name: id}}
	pkgs, err := d.reader.GetAffectedPackages(nil, &v6.GetPackageOptions{
		OSs: v6.OSSpecifiers{v6.AnyOSSpecified}, Vulnerabilities: vulns,
		PreloadOS: true, PreloadPackage: true, PreloadVulnerability: true, PreloadBlob: true,
	})
	if err != nil {
		return nil, fmt.Errorf("look up the packages %s names: %w", id, err)
	}
	var out []findings.Record
	for _, h := range pkgs {
		if h.Package == nil || h.Vulnerability == nil {
			continue
		}
		source := raterOf(h.Vulnerability.ProviderID)
		if os := h.OperatingSystem; os != nil && os.MajorVersion != "" {
			source += " " + strings.TrimSuffix(os.MajorVersion+"."+os.MinorVersion, ".")
		}
		out = append(out, handleRecord(h.Vulnerability, h.BlobValue, h.Package.Name, h.Package.Ecosystem, source))
	}
	cpes, err := d.reader.GetAffectedCPEs(nil, &v6.GetCPEOptions{Vulnerabilities: vulns, PreloadCPE: true, PreloadVulnerability: true, PreloadBlob: true})
	if err != nil {
		return nil, fmt.Errorf("look up the CPEs %s names: %w", id, err)
	}
	for _, h := range cpes {
		if h.CPE == nil || h.Vulnerability == nil {
			continue
		}
		name := strings.TrimSpace(h.CPE.Vendor + " " + h.CPE.Product)
		out = append(out, handleRecord(h.Vulnerability, h.BlobValue, name, "cpe", raterOf(h.Vulnerability.ProviderID)))
	}
	return out, nil
}

// handleRecord is the record of one affected package or CPE: the ranges of
// its blob joined, and the versions that fix them.
func handleRecord(v *v6.VulnerabilityHandle, blob *v6.PackageBlob, name, ecosystem, source string) findings.Record {
	r := findings.Record{Source: source}
	var aliases []vulnerability.Reference
	if v.BlobValue != nil {
		for _, a := range v.BlobValue.Aliases {
			aliases = append(aliases, vulnerability.Reference{ID: a})
		}
	}
	r.ID, r.Aliases = primaryID(v.Name, aliases)
	r.Package, r.Ecosystem = name, ecosystem
	if blob == nil {
		return r
	}
	var ranges, fixes []string
	for _, rg := range blob.Ranges {
		if rg.Version.Constraint != "" {
			ranges = append(ranges, rg.Version.Constraint)
		}
		if rg.Fix != nil && rg.Fix.Version != "" && rg.Fix.State == v6.FixedStatus {
			fixes = append(fixes, rg.Fix.Version)
		}
	}
	r.Range = strings.Join(ranges, " || ")
	if len(fixes) > 0 {
		r.FixState, r.FixedIn = findings.FixAvailable, strings.Join(fixes, ", ")
	}
	return r
}
