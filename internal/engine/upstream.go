package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	v6 "github.com/anchore/grype/grype/db/v6"
	"gorm.io/gorm"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
)

// rawDB returns the database Grype's reader reads, for queries its API does
// not offer.
func (d *DB) rawDB() (*gorm.DB, error) {
	g, ok := d.reader.(interface{ GetDB() *gorm.DB })
	if !ok {
		return nil, errors.New("the Grype database gives no access to its tables")
	}
	return g.GetDB(), nil
}

// CPERecords returns NVD's records of ids that name an application's CPE,
// keyed by id, one per range: Package is the CPE's vendor and product,
// Range its versions and FixedIn the version that ends the range. Grype's
// matchers give no RPM such records, as they match a distribution's
// packages by its own data only; fedora.Matcher.Unfixed compares them with
// an RPM's upstream version.
func (d *DB) CPERecords(ids []string) (map[string][]findings.Record, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	db, err := d.rawDB()
	if err != nil {
		return nil, err
	}
	list, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	// The vulnerability names have no index, so the CPE handles are read
	// once and their vulnerability looked up by its key: CROSS JOIN keeps
	// SQLite to that order.
	rows, err := db.Raw(`
		SELECT v.name, v.provider_id, c.vendor, c.product, b.value
		FROM affected_cpe_handles a
		CROSS JOIN vulnerability_handles v ON v.id = a.vulnerability_id
		CROSS JOIN cpes c ON c.id = a.cpe_id
		JOIN blobs b ON b.id = a.blob_id
		WHERE c.part = 'a' AND v.name IN (SELECT value FROM json_each(?))`, string(list)).Rows()
	if err != nil {
		return nil, fmt.Errorf("read the CPE records of %d vulnerabilities: %w", len(ids), err)
	}
	defer closeLogged(rows)
	out := map[string][]findings.Record{}
	for rows.Next() {
		var id, provider, vendor, product string
		var blob []byte
		if err := rows.Scan(&id, &provider, &vendor, &product, &blob); err != nil {
			return nil, fmt.Errorf("read the CPE records: %w", err)
		}
		var b v6.PackageBlob
		if err := json.Unmarshal(blob, &b); err != nil {
			return nil, fmt.Errorf("read the CPE record of %s: %w", id, err)
		}
		for _, rg := range b.Ranges {
			r := findings.Record{Source: raterOf(provider), Range: rg.Version.Constraint}
			r.ID, r.Package, r.Ecosystem = id, vendor+" "+product, "cpe"
			r.FixState, r.FixedIn = fixOf(rg.Fix)
			out[id] = append(out[id], r)
		}
	}
	return out, rows.Err()
}

// Published returns when NVD published ids, keyed by id; an id NVD does
// not know is left out.
func (d *DB) Published(ids []string) (map[string]time.Time, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	db, err := d.rawDB()
	if err != nil {
		return nil, err
	}
	list, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	rows, err := db.Raw(`
		SELECT name, published_date FROM vulnerability_handles
		WHERE provider_id = 'nvd' AND published_date IS NOT NULL AND name IN (SELECT value FROM json_each(?))`, string(list)).Rows()
	if err != nil {
		return nil, fmt.Errorf("read when NVD published %d vulnerabilities: %w", len(ids), err)
	}
	defer closeLogged(rows)
	out := map[string]time.Time{}
	for rows.Next() {
		var id string
		var t time.Time
		if err := rows.Scan(&id, &t); err != nil {
			return nil, fmt.Errorf("read when NVD published a vulnerability: %w", err)
		}
		out[id] = t
	}
	return out, rows.Err()
}

// RedHatRecords returns the records of Red Hat's data, for RHEL 9 and
// later, that name the source packages names, keyed by name. Red Hat names
// its source RPMs as Fedora does, so a record says that Red Hat found the
// vulnerability in the same source package; its versions are RHEL's and
// say nothing about Fedora's.
func (d *DB) RedHatRecords(names []string) (map[string][]findings.Record, error) {
	if len(names) == 0 {
		return nil, nil
	}
	db, err := d.rawDB()
	if err != nil {
		return nil, err
	}
	list, err := json.Marshal(names)
	if err != nil {
		return nil, err
	}
	rows, err := db.Raw(`
		SELECT p.name, v.name, o.major_version, b.value
		FROM packages p
		JOIN affected_package_handles a ON a.package_id = p.id
		JOIN operating_systems o ON o.id = a.operating_system_id
		JOIN vulnerability_handles v ON v.id = a.vulnerability_id
		JOIN blobs b ON b.id = a.blob_id
		WHERE o.name = 'redhat' AND CAST(o.major_version AS INTEGER) >= 9
			AND p.name IN (SELECT value FROM json_each(?))`, string(list)).Rows()
	if err != nil {
		return nil, fmt.Errorf("read Red Hat's records of %d packages: %w", len(names), err)
	}
	defer closeLogged(rows)
	out := map[string][]findings.Record{}
	for rows.Next() {
		var name, id, major string
		var blob []byte
		if err := rows.Scan(&name, &id, &major, &blob); err != nil {
			return nil, fmt.Errorf("read Red Hat's records: %w", err)
		}
		var b v6.PackageBlob
		if err := json.Unmarshal(blob, &b); err != nil {
			return nil, fmt.Errorf("read Red Hat's record of %s: %w", id, err)
		}
		for _, rg := range b.Ranges {
			r := findings.Record{Source: "Red Hat " + major, Range: rg.Version.Constraint}
			r.ID, r.Package, r.Ecosystem = id, name, inventory.RPM
			r.FixState, r.FixedIn = fixOf(rg.Fix)
			out[name] = append(out[name], r)
		}
	}
	return out, rows.Err()
}

// Unranged returns the records of distributions that name the software names
// for a CVE whose versions NVD does not give yet, keyed by name. Software no
// package manager installed is matched by NVD's ranges alone, so such a CVE
// shows nowhere for it: on 2026-12-16 that was six of nginx's, which NVD
// had published a week before. The records' versions are the
// distributions' own, which say nothing certain about the software's.
func (d *DB) Unranged(names []string) (map[string][]findings.Record, error) {
	d.unrangedMu.Lock()
	defer d.unrangedMu.Unlock()
	var missing []string
	for _, n := range names {
		if _, ok := d.unranged[n]; !ok && !slices.Contains(missing, n) {
			missing = append(missing, n)
		}
	}
	if len(missing) > 0 {
		read, err := d.readUnranged(missing)
		if err != nil {
			return nil, err
		}
		if d.unranged == nil {
			d.unranged = map[string][]findings.Record{}
		}
		for _, n := range missing {
			d.unranged[n] = read[n]
		}
	}
	out := map[string][]findings.Record{}
	for _, n := range names {
		if rs := d.unranged[n]; len(rs) > 0 {
			out[n] = rs
		}
	}
	return out, nil
}

func (d *DB) readUnranged(names []string) (map[string][]findings.Record, error) {
	db, err := d.rawDB()
	if err != nil {
		return nil, err
	}
	list, err := json.Marshal(names)
	if err != nil {
		return nil, err
	}
	// The packages are read first, by their index, and each vulnerability's
	// NVD record then by its own: CROSS JOIN and MATERIALIZED keep SQLite to
	// that order.
	rows, err := db.Raw(`
		WITH named AS MATERIALIZED (
			SELECT w.value AS software, v.name AS cve, v.provider_id AS provider, COALESCE(o.major_version, '') AS major, b.value AS blob
			FROM json_each(?) w
			CROSS JOIN packages p ON p.name = w.value COLLATE NOCASE
			CROSS JOIN affected_package_handles a ON a.package_id = p.id
			CROSS JOIN vulnerability_handles v ON v.id = a.vulnerability_id
			LEFT JOIN operating_systems o ON o.id = a.operating_system_id
			JOIN blobs b ON b.id = a.blob_id
			WHERE p.ecosystem IN ('rpm', 'deb', 'apk') AND v.name LIKE 'CVE-%'
		)
		SELECT software, cve, provider, major, blob FROM named
		LEFT JOIN vulnerability_handles n ON n.name = named.cve COLLATE NOCASE AND n.provider_id = 'nvd' COLLATE NOCASE
		WHERE n.status IS NULL OR n.status NOT IN ('active', 'rejected')
		ORDER BY software, cve, provider, CAST(major AS INTEGER)`, string(list)).Rows()
	if err != nil {
		return nil, fmt.Errorf("read what distributions name for %d programs: %w", len(names), err)
	}
	defer closeLogged(rows)
	out := map[string][]findings.Record{}
	var ids []string
	for rows.Next() {
		var name, id, provider, major string
		var blob []byte
		if err := rows.Scan(&name, &id, &provider, &major, &blob); err != nil {
			return nil, fmt.Errorf("read what distributions name for a program: %w", err)
		}
		var b v6.PackageBlob
		if err := json.Unmarshal(blob, &b); err != nil {
			return nil, fmt.Errorf("read the record of %s for %s: %w", id, name, err)
		}
		r := findings.Record{Source: strings.TrimSpace(raterOf(provider) + " " + major)}
		r.ID, r.Package = id, name
		for _, rg := range b.Ranges {
			r.Range = rg.Version.Constraint
			r.FixState, r.FixedIn = fixOf(rg.Fix)
		}
		out[name] = append(out[name], r)
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read what distributions name for a program: %w", err)
	}
	// NVD's ranges, for any product, decide once it gives them.
	slices.Sort(ids)
	ranged, err := d.CPERecords(slices.Compact(ids))
	if err != nil {
		return nil, err
	}
	for name, rs := range out {
		out[name] = slices.DeleteFunc(rs, func(r findings.Record) bool { return len(ranged[r.ID]) > 0 })
	}
	return out, nil
}

// fixOf turns a record's fix into a finding's fix state and version.
func fixOf(f *v6.Fix) (string, string) {
	if f == nil {
		return findings.FixUnknown, ""
	}
	switch f.State {
	case v6.FixedStatus:
		return findings.FixAvailable, f.Version
	case v6.NotFixedStatus:
		return findings.FixNone, ""
	case v6.WontFixStatus:
		return findings.FixWontFix, ""
	}
	return findings.FixUnknown, ""
}
