package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/findings"
)

func TestNormalizeRemote(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{"https", "https://github.com/Example/product-a.git", "github.com/example/product-a"},
		{"https with user", "https://user@github.com/example/product-a", "github.com/example/product-a"},
		{"scp", "git@github.com:example/product-a.git", "github.com/example/product-a"},
		{"ssh with port", "ssh://git@github.com:22/example/product-a.git", "github.com/example/product-a"},
		{"bare", "github.com/example/product-a", "github.com/example/product-a"},
		{"trailing slash", "https://github.com/example/product-a/", "github.com/example/product-a"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := NormalizeRemote(c.in); got != c.want {
				t.Errorf("NormalizeRemote(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestResolve(t *testing.T) {
	user := &Config{Products: map[string]UserProduct{
		"product-a": {
			Remote:      "git@github.com:example/product-a.git",
			ReleaseTags: ptr("v*"),
			NotShipped:  []string{"**/requirements_test.txt"},
		},
	}}
	repo := &ProductFile{Product: "product-a", NotShipped: []string{"**/tests/**"}}
	cases := []struct {
		name   string
		repo   *ProductFile
		origin string
		want   Product
	}{
		{"user config only, by remote", nil, "https://github.com/example/product-a", Product{
			Name: "product-a", Remote: "git@github.com:example/product-a.git", ReleaseTags: "v*",
			NotShipped: []string{"**/requirements_test.txt"}, Policy: findings.DefaultPolicy(),
		}},
		{"repo file wins key by key", repo, "", Product{
			Name: "product-a", Remote: "git@github.com:example/product-a.git", ReleaseTags: "v*",
			NotShipped: []string{"**/tests/**"}, Policy: findings.DefaultPolicy(),
		}},
		{"unknown repository", nil, "https://github.com/example/other", Product{Policy: findings.DefaultPolicy()}},
		{"repo file alone", &ProductFile{Product: "product-b", ReleaseTags: ptr("release-*")}, "", Product{Name: "product-b", ReleaseTags: "release-*", Policy: findings.DefaultPolicy()}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := user.Resolve(c.repo, c.origin); !reflect.DeepEqual(got, c.want) {
				t.Errorf("Resolve = %+v, want %+v", got, c.want)
			}
		})
	}
}

func TestParseProductFile(t *testing.T) {
	cases := []struct {
		name    string
		data    string
		wantErr string
	}{
		{"valid", "product = \"a\"\n[[vendored]]\nname = \"pdfjs-dist\"\necosystem = \"npm\"\nversion = \"6.4.299\"\nurl_pattern = \"x/v{version}/\"\n", ""},
		{"machine setting refused", "archive = \"/tmp\"\n", "unknown key archive"},
		{"remote refused", "remote = \"github.com/x/y\"\n", "unknown key remote"},
		{"typo named", "image_refs = \"x\"\n", "unknown key image_refs"},
		{"images are named in the command", "images = [\"ghcr.io/a/{name}:{tag}\"]\n", "name them in the command"},
		{"image_names too", "image_names = \"images.txt\"\n", "name them in the command"},
		{"older keys too", "images_file = \"x\"\nimage_ref = \"r/{image}\"\n", "name them in the command"},
		{"vendored without version", "[[vendored]]\nname = \"x\"\necosystem = \"npm\"\n", "needs name, ecosystem and version"},
		{"pattern without version", "[[vendored]]\nname = \"x\"\necosystem = \"npm\"\nversion = \"1\"\nurl_pattern = \"x/\"\n", "must contain {version}"},
		{"priority", "[priority]\nepss = 0.05\n[priority.deadlines]\ncritical = 15\n[priority.exposure]\ngateway = \"internet\"\n\"*\" = \"internal\"\n", ""},
		{"epss as a percentage", "[priority]\nepss = 10\n", "between 0 and 1"},
		{"unknown severity", "[priority.deadlines]\nsevere = 10\n", "priority.deadlines.severe"},
		{"zero days", "[priority.deadlines]\nhigh = 0\n", "above 0"},
		{"unknown exposure", "[priority.exposure]\ngateway = \"public\"\n", "use \"internet\" or \"internal\""},
		{"priority typo", "[priority]\ndeadline = 3\n", "unknown key priority.deadline"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParseProductFile([]byte(c.data), ".vsec.toml")
			switch {
			case c.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
				t.Fatalf("error = %v, want it to contain %q", err, c.wantErr)
			}
		})
	}
}

func TestResolvePolicy(t *testing.T) {
	user := &Config{
		Priority: &Priority{EPSS: ptr(0.2), Deadlines: map[string]int{"critical": 30, "high": 60}},
		Products: map[string]UserProduct{"product-a": {Priority: &Priority{Exposure: map[string]string{"*": "internal"}}}},
	}
	repo := &ProductFile{Product: "product-a", Priority: &Priority{Deadlines: map[string]int{"critical": 15}, Exposure: map[string]string{"gateway": "internet"}}}
	cases := []struct {
		name string
		got  findings.Policy
		want findings.Policy
	}{
		{"no product: the user config's table", user.Policy(), findings.Policy{EPSS: 0.2, Deadlines: map[findings.Severity]int{findings.Critical: 30, findings.High: 60}}},
		{"product section on top", user.Resolve(&ProductFile{Product: "product-a"}, "").Policy, findings.Policy{EPSS: 0.2,
			Deadlines: map[findings.Severity]int{findings.Critical: 30, findings.High: 60}, Exposure: map[string]string{"*": "internal"}}},
		{"each table replaced whole", user.Resolve(repo, "").Policy, findings.Policy{EPSS: 0.2,
			Deadlines: map[findings.Severity]int{findings.Critical: 15}, Exposure: map[string]string{"gateway": "internet"}}},
		{"defaults", (&Config{}).Policy(), findings.DefaultPolicy()},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !reflect.DeepEqual(c.got, c.want) {
				t.Errorf("policy = %+v, want %+v", c.got, c.want)
			}
		})
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_DATA_HOME", "")
	path := filepath.Join(dir, "config.toml")
	cases := []struct {
		name       string
		data       *string
		explicit   bool
		wantErr    bool
		wantMaxAge time.Duration
		wantArch   string
	}{
		{"missing default file gives defaults", nil, false, false, 36 * time.Hour, filepath.Join(dir, ".local/share/vsec/archive")},
		{"missing explicit file fails", nil, true, true, 0, ""},
		{"values and home expansion", ptr("archive = \"~/arch\"\nmax_age = \"12h\"\n"), true, false, 12 * time.Hour, filepath.Join(dir, "arch")},
		{"bad duration", ptr("max_age = \"soon\"\n"), true, true, 0, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if c.data != nil {
				if err := os.WriteFile(path, []byte(*c.data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cfg, err := Load(path, c.explicit)
			if c.wantErr {
				if err == nil {
					t.Fatal("want error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if time.Duration(cfg.MaxAge) != c.wantMaxAge || cfg.Archive != c.wantArch {
				t.Errorf("got max_age %s archive %s, want %s %s", time.Duration(cfg.MaxAge), cfg.Archive, c.wantMaxAge, c.wantArch)
			}
		})
	}
}

func TestFetchURL(t *testing.T) {
	cases := map[string]string{
		"github.com/example/app":             "git@github.com:example/app.git",
		"github.com/example/app.git":         "git@github.com:example/app.git",
		"git@github.com:example/app.git":     "git@github.com:example/app.git",
		"https://gitlab.example.com/a/b.git": "https://gitlab.example.com/a/b.git",
		"ssh://git@host:2222/a/b.git":        "ssh://git@host:2222/a/b.git",
		"file:///srv/git/app.git":            "file:///srv/git/app.git",
	}
	for in, want := range cases {
		if got := FetchURL(in); got != want {
			t.Errorf("FetchURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func ptr[T any](v T) *T { return &v }
