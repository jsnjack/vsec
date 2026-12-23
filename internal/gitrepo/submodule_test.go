package gitrepo

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestSubmodules(t *testing.T) {
	ctx := context.Background()
	dir := repo(t)
	first := rev(t, dir, "HEAD")
	git(t, dir, "update-index", "--add", "--cacheinfo", "160000,"+first+",mods/a lib")
	git(t, dir, "commit", "-q", "-m", "submodule")
	for commit, want := range map[string][]Submodule{first: nil, rev(t, dir, "HEAD"): {{Path: "mods/a lib", Commit: first}}} {
		if got, err := Submodules(ctx, dir, commit); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("Submodules(%s) = %v, %v; want %v", commit, got, err, want)
		}
	}
}

// Relative addresses resolve as git resolves them, and an address from
// .gitmodules reaches git only when it names a remote host.
func TestSubmoduleURL(t *testing.T) {
	ctx := context.Background()
	const https, ssh, scp = "https://git.example.com/acme/shop.git", "ssh://git@git.example.com:2222/acme/shop.git", "git@git.example.com:acme/shop.git"
	secret := filepath.Join(t.TempDir(), "secret")
	write(t, secret, "[submodule \"lib\"]\n\turl = https://included.example.com/lib.git\n")
	cases := []struct{ base, url, want string }{ // want "" when refused
		{https, "../lib.git", "https://git.example.com/acme/lib.git"},
		{https, "../../other/lib.git", "https://git.example.com/other/lib.git"},
		{https, "./lib.git", "https://git.example.com/acme/shop.git/lib.git"},
		{https + "/", "../lib.git", "https://git.example.com/acme/lib.git"},
		{ssh, "../lib.git", "ssh://git@git.example.com:2222/acme/lib.git"},
		{scp, "../lib.git", "git@git.example.com:acme/lib.git"},
		{scp, "../../lib.git", "git@git.example.com:lib.git"},
		{"git@git.example.com:/srv/shop.git", "../lib.git", "git@git.example.com:/srv/lib.git"},
		{https, "https://other.example.com/lib", "https://other.example.com/lib"},
		{https, "git@other.example.com:acme/lib.git", "git@other.example.com:acme/lib.git"},

		{https, "../../../evil.example.com/lib.git", ""},
		{scp, "../../../lib.git", ""},
		{"file:///srv/shop.git", "../lib.git", ""},
		{"/srv/shop.git", "../lib.git", ""},
		{https, "file:///srv/lib.git", ""},
		{https, "/srv/lib.git", ""},
		{https, "ext::sh -c id", ""},
		{https, "ext::https://git.example.com/lib", ""},
		{https, "-oProxyCommand=id", ""},
		{https, "ssh://-oProxyCommand=id/lib", ""},
		{https, "ssh://-oProxyCommand=id@h/lib", ""},
		{https, "-oProxyCommand=id@h:lib", ""},
		{https, "https://git.example.com/$(id)", ""},
		{https, "https://git.example.com/a;id", ""},
		{https, "https://git.example.com/a\\nb", ""},
	}
	for _, c := range cases {
		t.Run(c.url, func(t *testing.T) {
			dir := repo(t)
			write(t, filepath.Join(dir, ".gitmodules"), fmt.Sprintf("[include]\n\tpath = %s\n[submodule \"lib\"]\n\tpath = mods/lib\n\turl = \"%s\"\n", secret, c.url))
			git(t, dir, "add", ".")
			git(t, dir, "commit", "-q", "-m", "submodule")
			got, err := SubmoduleURL(ctx, dir, rev(t, dir, "HEAD"), "mods/lib", c.base)
			if got != c.want || (err == nil) != (c.want != "") || err != nil && !errors.Is(err, ErrBadSubmoduleURL) {
				t.Errorf("SubmoduleURL(%q from %q) = %q, %v; want %q", c.url, c.base, got, err, c.want)
			}
			if _, err := SubmoduleURL(ctx, dir, rev(t, dir, "HEAD"), "mods/other", c.base); !errors.Is(err, ErrNoSubmoduleURL) {
				t.Errorf("SubmoduleURL of a path .gitmodules lacks: %v", err)
			}
		})
	}
}

// FetchCommit keeps git to the given transports whatever the address or the
// user's git config says.
func TestFetchCommitTransports(t *testing.T) {
	ctx := context.Background()
	remote := repo(t)
	commit := rev(t, remote, "HEAD")
	marker := filepath.Join(t.TempDir(), "marker")
	t.Setenv("GIT_CONFIG_COUNT", "2")
	t.Setenv("GIT_CONFIG_KEY_0", "protocol.allow")
	t.Setenv("GIT_CONFIG_VALUE_0", "always")
	t.Setenv("GIT_CONFIG_KEY_1", "url.file://"+remote+".insteadOf")
	t.Setenv("GIT_CONFIG_VALUE_1", "https://git.example.com/lib.git")
	for _, c := range []struct {
		url, transports string
		ok              bool
	}{
		{"file://" + remote, FromDisk, true},
		{remote, FromDisk, true},
		{"file://" + remote, FromRemote, false},
		{"https://git.example.com/lib.git", FromRemote, false},
		{"ext::sh -c touch% " + marker, FromRemote, false},
		{"ext::sh -c touch% " + marker, FromDisk, false},
	} {
		dir := CloneDir(t.TempDir(), "example.com/acme/lib")
		if err := FetchCommit(ctx, dir, c.url, commit, c.transports); (err == nil) != c.ok {
			t.Errorf("FetchCommit(%s, %s) = %v, want success %v", c.url, c.transports, err, c.ok)
		}
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Errorf("git ran the command in the address: %v", err)
	}
	if err := FetchCommit(ctx, CloneDir(t.TempDir(), "example.com/acme/lib"), remote, "main", FromDisk); !errors.Is(err, ErrInvalidRef) {
		t.Errorf("FetchCommit of a branch = %v, want ErrInvalidRef: a tag or branch would be kept for later scans", err)
	}
}

// The address of one repository never puts its clone inside another's, or in
// the place of its lock file.
func TestCloneDirNested(t *testing.T) {
	shop := CloneDir("/cache", "example.com/acme/shop")
	for _, key := range []string{"example.com/acme/shop.git/hooks", "example.com/acme/shop.git.lock/x", "example.com/acme/x/../shop.git/refs"} {
		if dir := CloneDir("/cache", key); strings.HasPrefix(dir, shop+"/") || strings.HasPrefix(dir, shop+".lock/") {
			t.Errorf("CloneDir(%s) = %s, inside %s", key, dir, shop)
		}
	}
}

// A crafted commit can hold a symlink and a directory, or a submodule, of the
// same name. Its files are never written where the link points.
func TestArchiveStaysInside(t *testing.T) {
	ctx := context.Background()
	dir, outside := repo(t), t.TempDir()
	object := func(kind, data string) string {
		cmd := exec.Command("git", "-C", dir, "hash-object", "-w", "--literally", "-t", kind, "--stdin")
		cmd.Stdin = strings.NewReader(data)
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}
	entry := func(mode, name, id string) string {
		var raw []byte
		if _, err := fmt.Sscanf(id, "%x", &raw); err != nil {
			t.Fatal(err)
		}
		return mode + " " + name + "\x00" + string(raw)
	}
	link := entry("120000", "a", object("blob", outside))
	files := entry("40000", "a", object("tree", entry("100644", "planted", object("blob", "x"))))
	commit := func(tree string) string {
		out, err := exec.Command("git", "-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit-tree", "-m", "x", object("tree", tree)).Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}
	if err := Archive(ctx, dir, commit(link+files), t.TempDir(), "."); err == nil {
		t.Error("Archive of a directory over a link outside: no error")
	}
	dst := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dst, "a")); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"a", "a/b", "../x"} {
		if err := Archive(ctx, dir, rev(t, dir, "HEAD"), dst, sub); err == nil {
			t.Errorf("Archive into %s: no error", sub)
		}
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) > 0 {
		t.Errorf("written outside the export: %v, %v", entries, err)
	}
}

// A submodule at another commit is a change, also when .gitmodules tells git
// status to ignore it: such a tree is not its commit.
func TestChangesSubmodule(t *testing.T) {
	ctx := context.Background()
	dir := repo(t)
	lib := filepath.Join(dir, "lib")
	git(t, dir, "init", "-q", "-b", "main", lib)
	git(t, lib, "commit", "-q", "--allow-empty", "-m", "first")
	write(t, filepath.Join(dir, ".gitmodules"), "[submodule \"lib\"]\n\tpath = lib\n\turl = ../lib.git\n\tignore = all\n")
	git(t, dir, "update-index", "--add", "--cacheinfo", "160000,"+rev(t, lib, "HEAD")+",lib")
	git(t, dir, "add", ".gitmodules")
	git(t, dir, "commit", "-q", "-m", "submodule")
	if n, err := Changes(ctx, dir); err != nil || n != 0 {
		t.Errorf("Changes = %d, %v; want none", n, err)
	}
	git(t, lib, "commit", "-q", "--allow-empty", "-m", "second")
	if n, err := Changes(ctx, dir); err != nil || n != 1 {
		t.Errorf("Changes with the submodule at another commit = %d, %v; want 1", n, err)
	}
}
