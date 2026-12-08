package fedora

import (
	"reflect"
	"testing"
)

func upd(typ, title, notes string, nvrs []string, bugs ...bodhiBug) bodhiUpdate {
	u := bodhiUpdate{Alias: "FEDORA-2026-0000000001", Type: typ, Title: title, Notes: notes, Bugs: bugs}
	for _, nvr := range nvrs {
		u.Builds = append(u.Builds, bodhiBuild{NVR: nvr, Type: "rpm"})
	}
	return u
}

func secBug(title string) bodhiBug { return bodhiBug{ID: 1, Title: title, Security: true} }

func TestAttribute(t *testing.T) {
	two := []string{"curl-8.18.0-9.fc44", "libssh2-1.11.1-3.fc44"}
	cases := []struct {
		name     string
		update   bodhiUpdate
		want     []attribution
		wantKeep bool
	}{
		{
			name:     "single build takes bug title CVEs",
			update:   upd("security", "curl-8.18.0-9.fc44", "", []string{"curl-8.18.0-9.fc44"}, secBug("CVE-2026-11352 curl: overflow [fedora-all]")),
			want:     []attribution{{Build: "curl-8.18.0-9.fc44", CVE: "CVE-2026-11352"}},
			wantKeep: true,
		},
		{
			name:     "single build takes note CVEs in any case",
			update:   upd("security", "curl-8.18.0-9.fc44", "Fixes cve-2026-1111 and CVE-2026-2222.", []string{"curl-8.18.0-9.fc44"}),
			want:     []attribution{{Build: "curl-8.18.0-9.fc44", CVE: "CVE-2026-1111"}, {Build: "curl-8.18.0-9.fc44", CVE: "CVE-2026-2222"}},
			wantKeep: true,
		},
		{
			name:     "bug title CVEs go to the named component",
			update:   upd("security", "curl and libssh2", "", two, secBug("CVE-2026-1111, CVE-2026-2222 libssh2: bad parse")),
			want:     []attribution{{Build: "libssh2-1.11.1-3.fc44", CVE: "CVE-2026-1111"}, {Build: "libssh2-1.11.1-3.fc44", CVE: "CVE-2026-2222"}},
			wantKeep: true,
		},
		{
			name:     "bug title with an unknown component goes to the whole update",
			update:   upd("security", "curl and libssh2", "", two, secBug("CVE-2026-33333 openssh: bad parse")),
			want:     []attribution{{Build: "", CVE: "CVE-2026-33333"}},
			wantKeep: true,
		},
		{
			name:     "note line naming one build goes to that build",
			update:   upd("security", "curl and libssh2", "curl: fixes CVE-2026-44444\nlibssh2 and curl: CVE-2026-55555", two),
			want:     []attribution{{Build: "", CVE: "CVE-2026-55555"}, {Build: "curl-8.18.0-9.fc44", CVE: "CVE-2026-44444"}},
			wantKeep: true,
		},
		{
			name:     "a build-tied CVE drops its whole-update copy",
			update:   upd("security", "curl and libssh2", "Security fixes: CVE-2026-11352", two, secBug("CVE-2026-11352 curl: overflow")),
			want:     []attribution{{Build: "curl-8.18.0-9.fc44", CVE: "CVE-2026-11352"}},
			wantKeep: true,
		},
		{
			name:     "bugfix update naming a CVE is kept",
			update:   upd("bugfix", "curl-8.18.0-9.fc44", "Also fixes CVE-2026-77777", []string{"curl-8.18.0-9.fc44"}),
			want:     []attribution{{Build: "curl-8.18.0-9.fc44", CVE: "CVE-2026-77777"}},
			wantKeep: true,
		},
		{
			name:     "bugfix update with a security bug but no CVE is kept",
			update:   upd("bugfix", "curl-8.18.0-9.fc44", "", []string{"curl-8.18.0-9.fc44"}, secBug("curl: crash on bad input")),
			wantKeep: true,
		},
		{
			name:     "security update without any CVE is kept",
			update:   upd("security", "curl-8.18.0-9.fc44", "Security fix.", []string{"curl-8.18.0-9.fc44"}),
			wantKeep: true,
		},
		{
			name:     "enhancement without a CVE is dropped",
			update:   upd("enhancement", "curl-8.18.0-9.fc44", "New feature.", []string{"curl-8.18.0-9.fc44"}),
			wantKeep: false,
		},
		{
			name:     "CVE in a bug not flagged security is ignored",
			update:   upd("bugfix", "curl-8.18.0-9.fc44", "", []string{"curl-8.18.0-9.fc44"}, bodhiBug{ID: 2, Title: "CVE-2026-88888 curl: tracker"}),
			wantKeep: false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, got, keep := attribute(c.update)
			if keep != c.wantKeep {
				t.Errorf("keep = %v, want %v", keep, c.wantKeep)
			}
			if len(got) == 0 && len(c.want) == 0 {
				return
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("attributions = %v, want %v", got, c.want)
			}
		})
	}
}

func TestAttributeBuilds(t *testing.T) {
	one := 1
	u := bodhiUpdate{Builds: []bodhiBuild{
		{NVR: "openssl-3.5.4-2.fc44", Epoch: &one, Type: "rpm"},
		{NVR: "flatpak-thing-1-1", Type: "flatpak"},
		{NVR: "broken", Type: "rpm"},
	}}
	builds, _, _ := attribute(u)
	want := []build{{NVR: "openssl-3.5.4-2.fc44", Name: "openssl", EVR: EVR{Epoch: 1, Version: "3.5.4", Release: "2.fc44"}}}
	if !reflect.DeepEqual(builds, want) {
		t.Errorf("builds = %v, want %v", builds, want)
	}
}

func TestMentions(t *testing.T) {
	cases := []struct {
		name string
		line string
		pkg  string
		want bool
	}{
		{"name with colon", "curl: fixes CVE-2026-1", "curl", true},
		{"nvr", "Update to curl-8.18.0-9.fc44", "curl", true},
		{"end of sentence", "This fixes curl.", "curl", true},
		{"longer name before", "libcurl: fixes", "curl", false},
		{"subpackage after", "curl-minimal: fixes", "curl", false},
		{"dotted version of name", "python3.14: fixes", "python3", false},
		{"later whole word", "libcurl and curl", "curl", true},
		{"absent", "openssl: fixes", "curl", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := mentions(c.line, c.pkg); got != c.want {
				t.Errorf("mentions(%q, %q) = %v, want %v", c.line, c.pkg, got, c.want)
			}
		})
	}
}
