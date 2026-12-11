package discover

import (
	"bufio"
	"bytes"
	"encoding/json"
	"regexp"
	"sort"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"go.yaml.in/yaml/v3"
)

// requirementRE matches a requirement: a name, extras, and the version spec with
// any environment marker.
var requirementRE = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$`)

// requirements counts the pinned requirements of a pip requirements file and
// lists the others. Options, includes, editable installs, URLs and paths are
// left out: they name no package version to check.
func requirements(data []byte) (pinned int, unpinned []string) {
	text := strings.TrimPrefix(string(data), "\ufeff") // a byte-order mark, as Windows editors write
	text = strings.ReplaceAll(text, "\\\r\n", " ")
	text = strings.ReplaceAll(text, "\\\n", " ")
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		if i := strings.Index(line, " #"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") ||
			strings.Contains(line, "://") || strings.HasPrefix(line, ".") || strings.HasPrefix(line, "/") {
			continue
		}
		m := requirementRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name, spec := m[1], m[3]
		if i := strings.Index(spec, ";"); i >= 0 {
			spec = spec[:i]
		}
		if strings.HasPrefix(strings.TrimSpace(spec), "@") {
			continue // name @ URL
		}
		key := strings.ToLower(name)
		if seen[key] {
			continue
		}
		seen[key] = true
		if isPin(spec) {
			pinned++
		} else {
			unpinned = append(unpinned, name)
		}
	}
	return pinned, unpinned
}

// isPin reports whether a version spec names one exact version: ==1.2.3 or
// ===1.2.3, not ==1.* or a range.
func isPin(spec string) bool {
	spec = strings.TrimSpace(spec)
	if strings.Contains(spec, ",") {
		return false
	}
	v, ok := strings.CutPrefix(spec, "===")
	if !ok {
		v, ok = strings.CutPrefix(spec, "==")
	}
	return ok && strings.TrimSpace(v) != "" && !strings.Contains(v, "*")
}

// declared counts the dependencies a manifest without a lockfile declares, or
// returns -1 when it cannot read them.
func declared(name string, data []byte) int {
	if data == nil {
		return -1
	}
	switch name {
	case "package.json", "composer.json":
		var m map[string]any
		if json.Unmarshal(data, &m) != nil {
			return -1
		}
		n := 0
		for _, k := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "require", "require-dev"} {
			if deps, ok := m[k].(map[string]any); ok {
				n += len(deps)
			}
		}
		return n
	case "pyproject.toml":
		return pyprojectDeps(data)
	case "cargo.toml":
		var m map[string]any
		if toml.Unmarshal(data, &m) != nil {
			return -1
		}
		n := 0
		for _, k := range []string{"dependencies", "dev-dependencies", "build-dependencies"} {
			if deps, ok := m[k].(map[string]any); ok {
				n += len(deps)
			}
		}
		return n
	case "setup.cfg":
		return setupCfgDeps(data)
	case "gemfile":
		return countLines(data, regexp.MustCompile(`^\s*gem\s+['"]`))
	case "build.gradle", "build.gradle.kts":
		return countLines(data, regexp.MustCompile(`^\s*(implementation|api|compileOnly|runtimeOnly|kapt|ksp|annotationProcessor|testImplementation|androidTestImplementation|debugImplementation)\s*[( ]\s*["'(]`))
	}
	return -1
}

func pyprojectDeps(data []byte) int {
	var p struct {
		Project struct {
			Dependencies         []string            `toml:"dependencies"`
			OptionalDependencies map[string][]string `toml:"optional-dependencies"`
		} `toml:"project"`
		DependencyGroups map[string][]any `toml:"dependency-groups"`
		Tool             struct {
			Poetry struct {
				Dependencies map[string]any `toml:"dependencies"`
				Group        map[string]struct {
					Dependencies map[string]any `toml:"dependencies"`
				} `toml:"group"`
			} `toml:"poetry"`
		} `toml:"tool"`
	}
	if toml.Unmarshal(data, &p) != nil {
		return -1
	}
	n := len(p.Project.Dependencies)
	for _, deps := range p.Project.OptionalDependencies {
		n += len(deps)
	}
	for _, deps := range p.DependencyGroups {
		for _, d := range deps {
			if _, ok := d.(string); ok {
				n++
			}
		}
	}
	for name := range p.Tool.Poetry.Dependencies {
		if name != "python" {
			n++
		}
	}
	for _, g := range p.Tool.Poetry.Group {
		n += len(g.Dependencies)
	}
	return n
}

// setupCfgDeps counts the install_requires lines of a setup.cfg.
func setupCfgDeps(data []byte) int {
	n, in := 0, false
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "install_requires"):
			in = true
			if _, v, ok := strings.Cut(trimmed, "="); ok && strings.TrimSpace(v) != "" {
				n++
			}
		case in && trimmed != "" && (line[0] == ' ' || line[0] == '\t'):
			if !strings.HasPrefix(trimmed, "#") {
				n++
			}
		case in && trimmed != "":
			in = false
		}
	}
	return n
}

func countLines(data []byte, re *regexp.Regexp) int {
	n := 0
	for _, line := range strings.Split(string(data), "\n") {
		if re.MatchString(line) {
			n++
		}
	}
	return n
}

// varRE matches $NAME, ${NAME} and ${NAME:-default} in an image reference.
var varRE = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(:?-)?([^}]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)`)

// Expand replaces the variables in s, $NAME, ${NAME} and ${NAME:-default},
// with their values in args, or a ${NAME:-default}'s default; an empty value
// counts as none. It reports the first variable it could not replace, such
// as ${BASE_IMAGE}, and leaves it in s.
func Expand(s string, args map[string]string) (string, string) {
	missing := ""
	out := varRE.ReplaceAllStringFunc(s, func(m string) string {
		sub := varRE.FindStringSubmatch(m)
		name, hasDef, def := sub[1], sub[2] != "", sub[3]
		if name == "" {
			name = sub[4]
		}
		if v, ok := args[name]; ok && v != "" {
			return v
		}
		if hasDef {
			return def
		}
		if missing == "" {
			missing = "${" + name + "}"
		}
		return m
	})
	return out, missing
}

// containerfileImages returns the base images of a Containerfile: its FROM lines,
// with the build arguments declared before the first FROM expanded to their
// defaults. Stage names and scratch are left out.
func containerfileImages(data []byte) []Image {
	text := strings.ReplaceAll(string(data), "\\\r\n", " ")
	text = strings.ReplaceAll(text, "\\\n", " ")
	args := map[string]string{}
	stages := map[string]bool{}
	seenFrom := false
	var out []Image
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		switch strings.ToUpper(fields[0]) {
		case "ARG":
			if seenFrom {
				continue
			}
			for _, a := range fields[1:] {
				name, value, _ := strings.Cut(a, "=")
				args[name] = strings.Trim(value, `"'`)
			}
		case "FROM":
			seenFrom = true
			rest := fields[1:]
			for len(rest) > 0 && strings.HasPrefix(rest[0], "--") {
				rest = rest[1:]
			}
			if len(rest) == 0 {
				continue
			}
			ref, missing := Expand(rest[0], args)
			lower := strings.ToLower(ref)
			known := lower == "scratch" || stages[lower] || seen[ref]
			if len(rest) >= 3 && strings.EqualFold(rest[1], "as") {
				stages[strings.ToLower(rest[2])] = true
			}
			if known {
				continue
			}
			seen[ref] = true
			img := Image{Ref: ref, Skip: classify(ref)}
			if missing != "" {
				img.Skip = SkipUnresolved + " " + missing
			}
			out = append(out, img)
		}
	}
	return out
}

// classify returns why a reference is not pulled, or "" to pull it. A name with
// no registry, namespace, tag or digest, such as app-base, is an image another
// Containerfile builds; a bare image id names a local image.
func classify(ref string) string {
	if strings.HasPrefix(ref, "sha256:") {
		return SkipLocal
	}
	if strings.Contains(ref, "/") || strings.Contains(ref, ":") || strings.Contains(ref, "@") {
		return ""
	}
	return SkipLocal
}

// composeImages returns the images of a compose file's services; a service that
// builds its image is left out. A service without a build section pulls its
// image, so a name without a registry or tag is Docker Hub's latest, as
// docker and podman read it, unless another service of the file builds an
// image of that name.
func composeImages(data []byte) []Image {
	var c struct {
		Services map[string]struct {
			Image string `yaml:"image"`
			Build any    `yaml:"build"`
		} `yaml:"services"`
	}
	if yaml.Unmarshal(data, &c) != nil {
		return nil
	}
	built := map[string]bool{}
	for _, s := range c.Services {
		if s.Image != "" && s.Build != nil {
			ref, _ := Expand(s.Image, nil)
			built[pullRef(ref)] = true
		}
	}
	var out []Image
	seen := map[string]bool{}
	for _, s := range c.Services {
		if s.Image == "" || s.Build != nil {
			continue
		}
		ref, missing := Expand(s.Image, nil)
		img := Image{Ref: ref}
		switch {
		case missing != "":
			img.Skip = SkipUnresolved + " " + missing
		case built[pullRef(ref)]:
			img.Skip = SkipLocal
		default:
			if last := ref[strings.LastIndex(ref, "/")+1:]; !strings.ContainsAny(last, ":@") {
				img.Ref = pullRef(ref)
			}
			img.Skip = classify(img.Ref)
		}
		if seen[img.Ref] {
			continue
		}
		seen[img.Ref] = true
		out = append(out, img)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Ref < out[j].Ref })
	return out
}

// pullRef names the image docker and podman pull for ref: one without a
// registry is on Docker Hub, docker.io/library/postgres for postgres and
// docker.io/bitnami/redis for bitnami/redis, and one without a tag or
// digest is its latest. An image id is kept.
func pullRef(ref string) string {
	if strings.HasPrefix(ref, "sha256:") {
		return ref
	}
	first, _, ok := strings.Cut(ref, "/")
	switch {
	case !ok:
		ref = "docker.io/library/" + ref
	case !strings.ContainsAny(first, ".:") && first != "localhost":
		ref = "docker.io/" + ref
	}
	if last := ref[strings.LastIndex(ref, "/")+1:]; !strings.ContainsAny(last, ":@") {
		ref += ":latest"
	}
	return ref
}
