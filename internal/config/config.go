// Package config reads vsec's two TOML files: the user config with machine
// settings and default product settings, and a product's .vsec.toml, which
// wins key by key.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/jsnjack/vsec/internal/findings"
)

// RepoFile is the name of the product settings file in a repository.
const RepoFile = ".vsec.toml"

// Config is the user config.
type Config struct {
	Archive  string                 `toml:"archive"`
	MaxAge   Duration               `toml:"max_age"`
	Priority *Priority              `toml:"priority"` // defaults for every product and target
	Products map[string]UserProduct `toml:"products"`
	Path     string                 `toml:"-"` // the file it was read from, "" for defaults
}

// Priority is a [priority] table: the HTML report's settings. The name is from
// earlier versions, which gave every finding a priority.
type Priority struct {
	EPSS      *float64          `toml:"epss"`      // EPSS from which exploitation counts as likely
	Deadlines map[string]int    `toml:"deadlines"` // days to fix, by severity
	Exposure  map[string]string `toml:"exposure"`  // image name or "*" → internet or internal
}

// UserProduct is a [products.<name>] section of the user config.
type UserProduct struct {
	Remote      string     `toml:"remote"`
	ReleaseTags *string    `toml:"release_tags"`
	NotShipped  []string   `toml:"not_shipped"`
	Vendored    []Vendored `toml:"vendored"`
	Priority    *Priority  `toml:"priority"`
}

// ProductFile is a product's .vsec.toml.
type ProductFile struct {
	Product     string     `toml:"product"`
	ReleaseTags *string    `toml:"release_tags"`
	NotShipped  []string   `toml:"not_shipped"`
	Vendored    []Vendored `toml:"vendored"`
	Priority    *Priority  `toml:"priority"`
}

// Vendored describes files shipped without a package manager.
type Vendored struct {
	Name       string   `toml:"name"`
	Ecosystem  string   `toml:"ecosystem"`
	Version    string   `toml:"version"`
	Source     string   `toml:"source"`
	URLPattern string   `toml:"url_pattern"`
	Patches    []string `toml:"patches"`
}

// Product is the merged settings of one product.
type Product struct {
	Name        string // "" when neither file names the product
	Remote      string // from the user config
	ReleaseTags string
	NotShipped  []string
	Vendored    []Vendored
	Policy      findings.Policy // from the [priority] tables
}

// Duration is a time.Duration written as "36h" in TOML.
type Duration time.Duration

// UnmarshalText parses a Go duration.
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return fmt.Errorf("parse duration %q: %w", b, err)
	}
	*d = Duration(v)
	return nil
}

// MarshalText formats the duration.
func (d Duration) MarshalText() ([]byte, error) { return []byte(time.Duration(d).String()), nil }

// DefaultPath returns ~/.config/vsec/config.toml, honouring XDG_CONFIG_HOME.
func DefaultPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("find config directory: %w", err)
	}
	return filepath.Join(dir, "vsec", "config.toml"), nil
}

// Load reads the user config at path. A missing file gives the defaults unless the
// path was given explicitly.
func Load(path string, explicit bool) (*Config, error) {
	cfg := &Config{}
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist) && !explicit:
	case err != nil:
		return nil, fmt.Errorf("read config %s: %w", path, err)
	default:
		if err := decodeStrict(data, cfg, path, ""); err != nil {
			return nil, err
		}
		cfg.Path = path
	}
	if err := cfg.applyDefaults(); err != nil {
		return nil, err
	}
	if err := cfg.Priority.validate(path); err != nil {
		return nil, err
	}
	for name, p := range cfg.Products {
		if err := validateVendored(p.Vendored, path); err != nil {
			return nil, fmt.Errorf("product %s: %w", name, err)
		}
		if err := p.Priority.validate(path); err != nil {
			return nil, fmt.Errorf("product %s: %w", name, err)
		}
	}
	return cfg, nil
}

func (c *Config) applyDefaults() error {
	if c.Archive == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("find home directory: %w", err)
		}
		dataHome := os.Getenv("XDG_DATA_HOME")
		if dataHome == "" {
			dataHome = filepath.Join(home, ".local", "share")
		}
		c.Archive = filepath.Join(dataHome, "vsec", "archive")
	}
	archive, err := expandHome(c.Archive)
	if err != nil {
		return err
	}
	c.Archive = archive
	if c.MaxAge == 0 {
		c.MaxAge = Duration(36 * time.Hour)
	}
	if c.MaxAge < 0 {
		return fmt.Errorf("max_age %s is negative", time.Duration(c.MaxAge))
	}
	return nil
}

func expandHome(p string) (string, error) {
	if p != "~" && !strings.HasPrefix(p, "~/") {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("find home directory: %w", err)
	}
	return filepath.Join(home, strings.TrimPrefix(p, "~")), nil
}

// ParseProductFile reads a .vsec.toml. name is used in error messages.
func ParseProductFile(data []byte, name string) (*ProductFile, error) {
	pf := &ProductFile{}
	hint := "machine settings and remote belong in the user config, ~/.config/vsec/config.toml"
	if err := decodeStrict(data, pf, name, hint); err != nil {
		return nil, err
	}
	if err := validateVendored(pf.Vendored, name); err != nil {
		return nil, err
	}
	if err := pf.Priority.validate(name); err != nil {
		return nil, err
	}
	return pf, nil
}

// decodeStrict decodes TOML and names every unknown key with its file.
func decodeStrict(data []byte, v any, name, hint string) error {
	dec := toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields()
	err := dec.Decode(v)
	var strict *toml.StrictMissingError
	if errors.As(err, &strict) {
		var keys []string
		for _, e := range strict.Errors {
			keys = append(keys, strings.Join(e.Key(), "."))
		}
		msg := fmt.Sprintf("%s: unknown key %s", name, strings.Join(keys, ", "))
		if replaced(keys) {
			msg += "; " + replacedHint
		} else if hint != "" {
			msg += "; " + hint
		}
		return errors.New(msg)
	}
	if err != nil {
		return fmt.Errorf("parse %s: %w", name, err)
	}
	return nil
}

// replacedHint explains the settings that named a release's images. A scan
// takes its targets from the command line only, so a release's images are
// named there.
const replacedHint = `vsec no longer reads a release's images from settings; name them in the command: vsec . 'registry.example.com/project/*:v1.4.2' --as product@v1.4.2`

func replaced(keys []string) bool {
	for _, k := range keys {
		last := k[strings.LastIndex(k, ".")+1:]
		switch last {
		case "images", "image_names", "images_file", "image_ref":
			return true
		}
	}
	return false
}

func validateVendored(entries []Vendored, name string) error {
	for i, v := range entries {
		if v.Name == "" || v.Ecosystem == "" || v.Version == "" {
			return fmt.Errorf("%s: vendored entry %d needs name, ecosystem and version", name, i+1)
		}
		if v.URLPattern != "" && !strings.Contains(v.URLPattern, "{version}") {
			return fmt.Errorf("%s: vendored %s: url_pattern must contain {version}", name, v.Name)
		}
	}
	return nil
}

// severityNames are the keys of [priority.deadlines].
var severityNames = map[string]findings.Severity{
	"critical": findings.Critical, "high": findings.High, "medium": findings.Medium,
	"low": findings.Low, "negligible": findings.Negligible, "unknown": findings.Unknown,
}

func (p *Priority) validate(name string) error {
	if p == nil {
		return nil
	}
	if p.EPSS != nil && (*p.EPSS < 0 || *p.EPSS > 1) {
		return fmt.Errorf("%s: priority.epss %v must be between 0 and 1, such as 0.1 for 10%%", name, *p.EPSS)
	}
	for k, days := range p.Deadlines {
		if _, ok := severityNames[k]; !ok {
			return fmt.Errorf("%s: priority.deadlines.%s: use critical, high, medium, low, negligible or unknown", name, k)
		}
		if days <= 0 {
			return fmt.Errorf("%s: priority.deadlines.%s must be a number of days above 0", name, k)
		}
	}
	for k, e := range p.Exposure {
		if e != findings.ExposureInternet && e != findings.ExposureInternal {
			return fmt.Errorf("%s: priority.exposure.%s = %q: use %q or %q", name, k, e, findings.ExposureInternet, findings.ExposureInternal)
		}
	}
	return nil
}

// apply puts the keys p sets on top of the policy: epss replaces, and the
// deadlines and exposure tables each replace the whole table.
func (p *Priority) apply(pol *findings.Policy) {
	if p == nil {
		return
	}
	if p.EPSS != nil {
		pol.EPSS = *p.EPSS
	}
	if p.Deadlines != nil {
		pol.Deadlines = map[findings.Severity]int{}
		for k, days := range p.Deadlines {
			pol.Deadlines[severityNames[k]] = days
		}
	}
	if p.Exposure != nil {
		pol.Exposure = p.Exposure
	}
}

// Policy returns the priority settings for a target that is not a product,
// such as an image: the user config's [priority] table.
func (c *Config) Policy() findings.Policy {
	pol := findings.DefaultPolicy()
	c.Priority.apply(&pol)
	return pol
}

// Resolve merges the product settings for a repository: the user config section
// whose remote matches originURL, then repo on top. repo is nil when the scanned
// commit has no .vsec.toml.
func (c *Config) Resolve(repo *ProductFile, originURL string) Product {
	var p Product
	name := ""
	if repo != nil && repo.Product != "" {
		name = repo.Product
	}
	var user *UserProduct
	if name != "" {
		if up, ok := c.Products[name]; ok {
			user = &up
		}
	}
	if user == nil && originURL != "" {
		want := NormalizeRemote(originURL)
		for n, up := range c.Products {
			if up.Remote != "" && NormalizeRemote(up.Remote) == want {
				up := up
				user = &up
				if name == "" {
					name = n
				}
				break
			}
		}
	}
	p.Name = name
	p.Policy = c.Policy()
	if user != nil {
		user.Priority.apply(&p.Policy)
		p.Remote = user.Remote
		p.ReleaseTags = deref(user.ReleaseTags)
		p.NotShipped = user.NotShipped
		p.Vendored = user.Vendored
	}
	if repo != nil {
		if repo.ReleaseTags != nil {
			p.ReleaseTags = *repo.ReleaseTags
		}
		if repo.NotShipped != nil {
			p.NotShipped = repo.NotShipped
		}
		if repo.Vendored != nil {
			p.Vendored = repo.Vendored
		}
		repo.Priority.apply(&p.Policy)
	}
	return p
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

var scpLike = regexp.MustCompile(`^(?:[^@/]+@)?([^:/]+):(.+)$`)

// NormalizeRemote reduces a git remote URL to host/path, without scheme, user,
// port or .git, so the SSH and HTTPS forms of one repository compare equal.
func NormalizeRemote(u string) string {
	u = strings.TrimSpace(u)
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
		if at := strings.Index(u, "@"); at >= 0 && at < strings.Index(u+"/", "/") {
			u = u[at+1:]
		}
		if slash := strings.Index(u, "/"); slash >= 0 {
			host := u[:slash]
			if colon := strings.Index(host, ":"); colon >= 0 {
				host = host[:colon]
			}
			u = host + u[slash:]
		}
	} else if m := scpLike.FindStringSubmatch(u); m != nil {
		u = m[1] + "/" + m[2]
	}
	u = strings.TrimSuffix(strings.TrimSuffix(u, "/"), ".git")
	return strings.ToLower(u)
}

// FetchURL returns the URL vsec fetches a repository address from: the
// address as written when it is a URL or an SSH address such as
// git@github.com:org/repo.git, and SSH for the host/path form, as
// github.com/org/repo, because a private repository refuses HTTPS without a
// login and git must not ask for one.
func FetchURL(address string) string {
	address = strings.TrimSpace(address)
	if strings.Contains(address, "://") || scpLike.MatchString(address) {
		return address
	}
	host, path, _ := strings.Cut(address, "/")
	return "git@" + host + ":" + strings.TrimSuffix(path, ".git") + ".git"
}
