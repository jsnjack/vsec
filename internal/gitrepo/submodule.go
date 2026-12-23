package gitrepo

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
)

// Submodule is a git submodule as a commit records it.
type Submodule struct {
	Path   string // in the repository
	Commit string
}

// Submodules lists the submodules a commit records, without those nested in
// them. git archive writes an empty directory for each.
func Submodules(ctx context.Context, dir, commit string) ([]Submodule, error) {
	out, err := run(ctx, dir, "ls-tree", "-r", "-z", "--full-tree", commit)
	if err != nil {
		return nil, err
	}
	var subs []Submodule
	for _, line := range splitZ(out) {
		meta, p, _ := strings.Cut(line, "\t")
		if c, ok := strings.CutPrefix(meta, "160000 commit "); ok {
			subs = append(subs, Submodule{Path: p, Commit: c})
		}
	}
	return subs, nil
}

// Errors of the submodules SubmoduleURL gives no address for.
var (
	ErrNoSubmoduleURL  = errors.New(".gitmodules gives no address for it")
	ErrBadSubmoduleURL = errors.New("not an https or ssh address")
)

// SubmoduleURL returns the address .gitmodules gives, at a commit, for the
// submodule at subPath. A relative address (../lib.git) is resolved against
// base, the address of the repository itself, as git does.
//
// Whoever wrote the commit wrote .gitmodules, so only an address of a remote
// host is returned: no local path, no file:// and no remote helper such as
// ext::, which runs a command.
func SubmoduleURL(ctx context.Context, dir, commit, subPath, base string) (string, error) {
	blob := commit + ":.gitmodules"
	if _, err := run(ctx, dir, "cat-file", "-e", blob); err != nil {
		return "", ErrNoSubmoduleURL
	}
	// Without --no-includes, git would read the files an include.path names.
	out, err := run(ctx, dir, "config", "--no-includes", "--blob", blob, "-z", "--list")
	if err != nil {
		return "", err
	}
	type entry struct{ path, url string }
	entries := map[string]*entry{} // by the submodule's name
	for _, kv := range splitZ(out) {
		key, value, _ := strings.Cut(kv, "\n")
		rest, ok := strings.CutPrefix(key, "submodule.")
		i := strings.LastIndex(rest, ".")
		if !ok || i < 0 {
			continue
		}
		name, field := rest[:i], rest[i+1:]
		if entries[name] == nil {
			entries[name] = &entry{}
		}
		switch field {
		case "path":
			entries[name].path = path.Clean(value)
		case "url":
			entries[name].url = value
		}
	}
	for _, e := range entries {
		if e.path != subPath || e.url == "" {
			continue
		}
		url, err := resolveURL(base, e.url)
		if err != nil {
			return "", err
		}
		// ssh://-x/y also has the form of SSH's host:path.
		if !remoteURL.MatchString(url) && (strings.Contains(url, "://") || !remoteSCP.MatchString(url)) {
			if url != e.url {
				return "", fmt.Errorf("%q in .gitmodules stands for %q, which is %w", e.url, url, ErrBadSubmoduleURL)
			}
			return "", fmt.Errorf("%q in .gitmodules is %w", e.url, ErrBadSubmoduleURL)
		}
		return url, nil
	}
	return "", ErrNoSubmoduleURL
}

// Remote addresses: a URL, or SSH's user@host:path. Neither user nor host
// starts with -, which ssh would read as an option. The characters are those
// a shell takes literally, because an error's fix is a command with the
// address in it.
var (
	remoteURL = regexp.MustCompile(`^(?:https?|ssh|git)://(?:[\w.~%+=][\w.~%+=:-]*@)?\w[\w.-]*(?::\d+)?/[\w.~%+,=:@/-]+$`)
	remoteSCP = regexp.MustCompile(`^(?:[\w.~+][\w.~+-]*@)?\w[\w.-]*:[\w.~%+,=@/][\w.~%+,=:@/-]*$`)
)

// resolveURL resolves an address of .gitmodules that starts with ./ or ../
// against base; any other is returned as it is. ../ never leaves base's host.
func resolveURL(base, rel string) (string, error) {
	if !strings.HasPrefix(rel, "./") && !strings.HasPrefix(rel, "../") {
		return rel, nil
	}
	root, dir := "", base // root is the scheme and host, which stay
	if i := strings.Index(base, "://"); i >= 0 {
		host, p, _ := strings.Cut(base[i+3:], "/")
		root, dir = base[:i+3]+host+"/", p
	} else if host, p, ok := strings.Cut(base, ":"); ok && !strings.Contains(host, "/") {
		root, dir = host+":", p
		if abs, ok := strings.CutPrefix(p, "/"); ok {
			root, dir = host+":/", abs
		}
	}
	dir = strings.TrimRight(dir, "/")
	rest := rel
	for {
		if r, ok := strings.CutPrefix(rest, "./"); ok {
			rest = r
			continue
		}
		r, ok := strings.CutPrefix(rest, "../")
		if !ok {
			break
		}
		if dir == "" {
			return "", fmt.Errorf("%q in .gitmodules leaves the host of %s, so it is %w", rel, base, ErrBadSubmoduleURL)
		}
		rest, dir = r, dir[:max(strings.LastIndex(dir, "/"), 0)]
	}
	if dir != "" {
		dir += "/"
	}
	return root + dir + rest, nil
}

// What FetchCommit may read from, as git's GIT_ALLOW_PROTOCOL.
const (
	FromRemote = "http:https:ssh:git"
	FromDisk   = "file"
)

// FetchCommit makes the cache clone dir hold a commit of the repository at
// url, as FetchRef does, but lets git use only the given transports, also
// after a redirect or an insteadOf of the user's git config.
func FetchCommit(ctx context.Context, dir, url, commit, transports string) error {
	if !fullCommit.MatchString(commit) {
		return fmt.Errorf("%q: %w", commit, ErrInvalidRef)
	}
	_, _, err := fetchRef(ctx, dir, url, commit, "GIT_ALLOW_PROTOCOL="+transports)
	return err
}
