package fedora

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"strconv"
	"testing"
)

// rawUpdate decodes a fake Bodhi update as a page does, keeping its raw JSON.
func rawUpdate(t *testing.T, m map[string]any) bodhiUpdate {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var u bodhiUpdate
	if err := json.Unmarshal(raw, &u); err != nil {
		t.Fatal(err)
	}
	u.Raw = raw
	return u
}

func storedRows(t *testing.T, db *sql.DB, query string) []string {
	t.Helper()
	rows, err := db.Query(query)
	if err != nil {
		t.Fatal(err)
	}
	defer closeRows(context.Background(), rows)
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestMigrateAttributesStoredUpdatesAgain(t *testing.T) {
	cases := []struct {
		name        string
		version     string // the attribution version the store records
		wantCVEs    []string
		wantUpdates []string
		wantBuilds  []string
	}{
		{
			name:        "updates attributed by an older version are attributed again, and those no longer kept removed",
			version:     "0",
			wantCVEs:    []string{"FEDORA-A curl-8.18.0-9.fc44 CVE-2026-1111"},
			wantUpdates: []string{"FEDORA-A"},
			wantBuilds:  []string{"curl-8.18.0-9.fc44"},
		},
		{
			name:        "updates attributed by this version are left alone",
			version:     strconv.Itoa(attributionVersion),
			wantCVEs:    []string{"FEDORA-A  CVE-2026-9999"},
			wantUpdates: []string{"FEDORA-A", "FEDORA-C"},
			wantBuilds:  []string{"curl-8.18.0-9.fc44", "zsh-5.9-20.fc44"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			db := testStore(t).DataDB()
			kept := rawUpdate(t, fakeUpdate("FEDORA-A", "security", "high", "2026-12-01 01:00:00", []string{"curl-8.18.0-9.fc44"}, "Fixes CVE-2026-1111"))
			dropped := rawUpdate(t, fakeUpdate("FEDORA-C", "enhancement", "unspecified", "2026-12-01 01:00:00", []string{"zsh-5.9-20.fc44"}, "New upstream release"))
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			// A different rule tied the CVE to the whole update and kept an
			// enhancement that names none.
			for _, w := range []struct {
				u     bodhiUpdate
				attrs []attribution
			}{
				{kept, []attribution{{CVE: "CVE-2026-9999"}}},
				{dropped, nil},
			} {
				builds, _, _ := attribute(w.u)
				if err := writeUpdate(ctx, tx, 44, w.u, builds, w.attrs, "old"); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := tx.Exec(`UPDATE fedora_meta SET value = ? WHERE key = ?`, c.version, attributionKey); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if err := Migrate(ctx, db); err != nil {
				t.Fatalf("Migrate: %v", err)
			}
			if got := storedRows(t, db, `SELECT alias || ' ' || build || ' ' || cve FROM fedora_cves ORDER BY 1`); !reflect.DeepEqual(got, c.wantCVEs) {
				t.Errorf("ids = %q, want %q", got, c.wantCVEs)
			}
			if got := storedRows(t, db, `SELECT alias FROM fedora_updates ORDER BY 1`); !reflect.DeepEqual(got, c.wantUpdates) {
				t.Errorf("updates = %q, want %q", got, c.wantUpdates)
			}
			if got := storedRows(t, db, `SELECT nvr FROM fedora_builds ORDER BY 1`); !reflect.DeepEqual(got, c.wantBuilds) {
				t.Errorf("builds = %q, want %q", got, c.wantBuilds)
			}
			if current, err := storedAttribution(ctx, db); err != nil || !current {
				t.Errorf("attribution version current = %v, %v; want true", current, err)
			}
		})
	}
}
