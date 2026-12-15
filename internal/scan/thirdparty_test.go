package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/inventory"
)

// testRPM is an installed RPM of a test SBOM.
type testRPM struct {
	name, vendor string
	files        []string
}

// syftJSON writes a Syft JSON SBOM that lists rpms as installed.
func syftJSON(t *testing.T, rpms ...testRPM) []byte {
	t.Helper()
	artifacts := []map[string]any{}
	for i, r := range rpms {
		files := []map[string]any{}
		for _, f := range r.files {
			files = append(files, map[string]any{"path": f, "mode": 0o100644, "size": 1})
		}
		artifacts = append(artifacts, map[string]any{
			"id": fmt.Sprintf("p%d", i), "name": r.name, "version": "1.0-1.fc44", "type": "rpm", "foundBy": "rpm-db-cataloger",
			"locations": []map[string]any{{"path": "/usr/lib/sysimage/rpm/rpmdb.sqlite"}}, "licenses": []any{}, "language": "", "cpes": []any{},
			"purl": "pkg:rpm/" + r.name + "@1.0-1.fc44", "metadataType": "rpm-db-entry",
			"metadata": map[string]any{"name": r.name, "version": "1.0", "release": "1.fc44", "architecture": "x86_64", "sourceRpm": r.name + "-1.0-1.fc44.src.rpm",
				"size": 1, "vendor": r.vendor, "files": files},
		})
	}
	doc := map[string]any{"artifacts": artifacts, "artifactRelationships": []any{},
		"source":     map[string]any{"id": "s", "name": "web", "version": "", "type": "directory", "metadata": map[string]any{"path": "/"}},
		"distro":     map[string]any{"id": "fedora", "versionID": "44"},
		"descriptor": map[string]any{"name": "syft", "version": "1.57.2"},
		"schema":     map[string]any{"version": "16.1.13", "url": "https://raw.githubusercontent.com/anchore/syft/main/schema/json/schema-16.1.13.json"}}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

var releaseRPM = testRPM{"fedora-release-common", "Fedora Project", []string{"/usr/lib/os-release"}}

// An image saved before vsec read third-party RPMs and every RPM's
// changelog gets the files once: at once what needs no image, such as the
// third-party file of an image whose SBOM lists none, and the rest from the
// image. Without the image, the rest stays as it was, and the scan says why.
func TestCompleteImage(t *testing.T) {
	ctx := context.Background()
	env := testEnv(t)
	task := display.New(io.Discard).Task("web", "web")
	save := func(digit string, rpms ...testRPM) *inventory.Manifest {
		m, err := env.Archive.SaveImage(ctx, inventory.Manifest{Digest: "sha256:" + strings.Repeat(digit, 64)}, map[string][]byte{inventory.SBOMFile: syftJSON(t, rpms...)})
		if err != nil {
			t.Fatal(err)
		}
		return m
	}

	t.Run("no RPMs: both added without the image", func(t *testing.T) {
		m, err := completeImage(ctx, env, save("0"), "r/web@sha256:0", nil, task)
		if err != nil {
			t.Fatal(err)
		}
		if !m.Has(inventory.ThirdPartyFile) || !m.Has(inventory.ChangelogCVEsFile) || m.Unread != "" {
			t.Fatalf("manifest = %+v", m)
		}
		u, err := unitFromManifest(m)
		if err != nil || u.ChangelogsUnread != "" || len(u.Changelogs) != 0 {
			t.Errorf("unit changelogs = %v, %q, %v", u.Changelogs, u.ChangelogsUnread, err)
		}
	})

	t.Run("no third-party RPMs: the third-party file without the image", func(t *testing.T) {
		m, err := completeImage(ctx, env, save("1", releaseRPM, testRPM{"bash", "Fedora Project", nil}), "r/web@sha256:1", nil, task)
		if err != nil {
			t.Fatal(err)
		}
		if !m.Has(inventory.ThirdPartyFile) || m.Has(inventory.ChangelogCVEsFile) || m.Unread != "no registry access" {
			t.Fatalf("manifest = %+v", m)
		}
		u, err := unitFromManifest(m)
		if err != nil || u.ThirdParty.Vendor != "Fedora Project" || len(u.ThirdParty.RPMs) != 0 || u.ThirdParty.Unread {
			t.Errorf("unit third-party = %+v, %v", u.ThirdParty, err)
		}
		if u.ChangelogsUnread != "no registry access" {
			t.Errorf("changelogs unread = %q, want no registry access", u.ChangelogsUnread)
		}
	})

	t.Run("third-party RPMs without the image: kept as it was", func(t *testing.T) {
		m, err := completeImage(ctx, env, save("2", releaseRPM, testRPM{"nginx-custom", "", []string{"/usr/bin/nginx"}}), "r/web@sha256:2", nil, task)
		if err != nil {
			t.Fatal(err)
		}
		if m.Has(inventory.ThirdPartyFile) || m.Unread != "no registry access" {
			t.Fatalf("manifest = %+v", m)
		}
		u, err := unitFromManifest(m)
		if err != nil {
			t.Fatal(err)
		}
		u.Location = "web"
		tp := u.thirdParty()
		if len(tp) != 1 || tp[0].Name != "nginx-custom" || tp[0].Unread != "no registry access" || tp[0].Distro != "Fedora Project" {
			t.Errorf("summary = %+v", tp)
		}
		var out matched
		found, err := (&Data{}).matchThirdParty(ctx, u, &out)
		if err != nil || found != nil {
			t.Fatalf("matchThirdParty = %v, %v", found, err)
		}
		want := "web: the third-party RPM nginx-custom 1.0-1.fc44 is not checked, as what is inside was not read: no registry access"
		if len(out.Warnings) != 1 || out.Warnings[0] != want {
			t.Errorf("warnings %q\nwant %q", out.Warnings, want)
		}
	})

	t.Run("a saved file is read back", func(t *testing.T) {
		m := save("3", releaseRPM, testRPM{"nginx-custom", "", []string{"/usr/bin/nginx"}})
		saved := inventory.ThirdParty{Vendor: "Fedora Project", RPMs: []inventory.ThirdPartyRPM{{Name: "nginx-custom", Version: "1.0-1.fc44",
			Inside: []inventory.Identified{{Name: "nginx", Version: "1.31.9", CPEs: []string{"cpe:2.3:a:f5:nginx:1.31.9:*:*:*:*:*:*:*"}, Paths: []string{"/usr/bin/nginx"}}}}}}
		data, err := json.Marshal(saved)
		if err != nil {
			t.Fatal(err)
		}
		if m, err = env.Archive.AddFile(ctx, m, inventory.ThirdPartyFile, data); err != nil {
			t.Fatal(err)
		}
		u, err := unitFromManifest(m)
		if err != nil {
			t.Fatal(err)
		}
		tp := thirdPartyRPMs("web", u.ThirdParty, u.Unread, u.Packages)
		if len(tp) != 1 || tp[0].Unread != "" || len(tp[0].Checked) != 1 || tp[0].Checked[0] != "nginx 1.31.9" {
			t.Errorf("summary = %+v", tp)
		}
		if pkgs := u.ThirdParty.Packages(); len(pkgs) != 1 || pkgs[0].RPM != "nginx-custom" {
			t.Errorf("packages = %+v", pkgs)
		}
	})
}
