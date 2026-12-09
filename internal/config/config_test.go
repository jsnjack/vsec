package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jsnjack/secscan/internal/findings"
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
			Images:      []string{"old.example.com/{name}:{commit}"},
			ImageNames:  ptr("images.txt"),
			NotShipped:  []string{"**/requirements_test.txt"},
		},
	}}
	repo := &ProductFile{Product: "product-a", Images: []string{"registry.example.com/{name}:{commit}"}}
	cases := []struct {
		name   string
		repo   *ProductFile
		origin string
		want   Product
	}{
		{"user config only, by remote", nil, "https://github.com/example/product-a", Product{
			Name: "product-a", Remote: "git@github.com:example/product-a.git", ReleaseTags: "v*", ImageNames: "images.txt",
			Images: []string{"old.example.com/{name}:{commit}"}, NotShipped: []string{"**/requirements_test.txt"}, Policy: findings.DefaultPolicy(),
		}},
		{"repo file wins key by key", repo, "", Product{
			Name: "product-a", Remote: "git@github.com:example/product-a.git", ReleaseTags: "v*", ImageNames: "images.txt",
			Images: []string{"registry.example.com/{name}:{commit}"}, NotShipped: []string{"**/requirements_test.txt"}, Policy: findings.DefaultPolicy(),
		}},
		{"unknown repository", nil, "https://github.com/example/other", Product{Policy: findings.DefaultPolicy()}},
		{"repo file alone", &ProductFile{Product: "product-b", Images: []string{"ghcr.io/b/app:{version}"}}, "", Product{Name: "product-b", Images: []string{"ghcr.io/b/app:{version}"}, Policy: findings.DefaultPolicy()}},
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
		{"valid", "product = \"a\"\nimages = [\"ghcr.io/a/{name}:{version}\"]\nimage_names = \"images.txt\"\n[[vendored]]\nname = \"pdfjs-dist\"\necosystem = \"npm\"\nversion = \"6.4.299\"\nurl_pattern = \"x/v{version}/\"\n", ""},
		{"machine setting refused", "archive = \"/tmp\"\n", "unknown key archive"},
		{"remote refused", "remote = \"github.com/x/y\"\n", "unknown key remote"},
		{"typo named", "image_refs = \"x\"\n", "unknown key image_refs"},
		{"replaced keys explained", "images_file = \"x\"\nimage_ref = \"r/{image}\"\n", "images_file and image_ref were replaced"},
		{"unknown placeholder", "images = [\"ghcr.io/a/{image}:{tag}\"]\n", "unknown placeholder {image}"},
		{"empty image", "images = [\" \"]\n", "empty entry"},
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
			_, err := ParseProductFile([]byte(c.data), ".secscan.toml")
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
		{"missing default file gives defaults", nil, false, false, 36 * time.Hour, filepath.Join(dir, ".local/share/secscan/archive")},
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

func TestFill(t *testing.T) {
	commit := "aaa2dfb5c0ffee0000000000000000000000beef"
	cases := []struct {
		template, name, tag, want string
	}{
		{"registry.example.com/x/{name}-production:{commit}", "worker", "v1.4.0", "registry.example.com/x/worker-production:" + commit},
		{"ghcr.io/acme/shop:{version}", "", "v1.4.2", "ghcr.io/acme/shop:1.4.2"},
		{"ghcr.io/acme/shop:{tag}", "", "v1.4.2", "ghcr.io/acme/shop:v1.4.2"},
		{"ghcr.io/acme/shop:{version}", "", "version-2", "ghcr.io/acme/shop:version-2"},
		{"ghcr.io/acme/shop:{short}", "", "v1", "ghcr.io/acme/shop:aaa2dfb"},
	}
	for _, c := range cases {
		if got := Fill(c.template, c.name, Vars{Tag: c.tag, Commit: commit}); got != c.want {
			t.Errorf("Fill(%q, %q, %q) = %q, want %q", c.template, c.name, c.tag, got, c.want)
		}
	}
}

func TestCheckImages(t *testing.T) {
	cases := []struct {
		name    string
		p       Product
		wantErr string
	}{
		{"one image per release", Product{Images: []string{"ghcr.io/a/app:{version}"}}, ""},
		{"names from a file", Product{Images: []string{"r/{name}:{commit}"}, ImageNames: "images.txt"}, ""},
		{"no images", Product{}, ""},
		{"{name} without a file", Product{Images: []string{"r/{name}:{commit}"}}, "image_names is not set"},
		{"file without {name}", Product{Images: []string{"r/app:{commit}"}, ImageNames: "images.txt"}, "no image uses {name}"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := c.p.CheckImages()
			if (err == nil) != (c.wantErr == "") || (err != nil && !strings.Contains(err.Error(), c.wantErr)) {
				t.Errorf("CheckImages = %v, want %q", err, c.wantErr)
			}
		})
	}
}

func TestFetchURL(t *testing.T) {
	cases := map[string]string{
		"github.com/example/app":             "https://github.com/example/app",
		"git@github.com:example/app.git":     "git@github.com:example/app.git",
		"https://gitlab.example.com/a/b.git": "https://gitlab.example.com/a/b.git",
		"ssh://git@host:2222/a/b.git":        "ssh://git@host:2222/a/b.git",
		"/srv/git/app.git":                   "/srv/git/app.git",
		"file:///srv/git/app.git":            "file:///srv/git/app.git",
	}
	for in, want := range cases {
		if got := FetchURL(in); got != want {
			t.Errorf("FetchURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func ptr[T any](v T) *T { return &v }
