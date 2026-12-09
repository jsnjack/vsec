package scan

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/display"
)

// imageSpec is one image to read: the name findings are reported under, and
// its reference.
type imageSpec struct {
	Name string
	Ref  string
}

// namePattern is what * stands for in an image pattern: one or more path
// parts of a repository name.
const namePattern = `([a-z0-9][a-z0-9._/-]*)`

// imageSearch is an image pattern turned into what the registry is asked: the
// registry, the repositories that match, and the tag.
type imageSearch struct {
	host    string
	pattern *regexp.Regexp // matches a repository and captures what * stands for
	tag     string         // ":v1.4.2", or "" for latest
	shown   string         // the repository as written, "project/*-production"
}

// searchOf prepares the search for a reference with one * in its repository,
// such as registry.example.com/project/*-production:v1.4.2.
func searchOf(pattern string) (imageSearch, error) {
	host, rest, ok := strings.Cut(pattern, "/")
	if !ok || (!strings.ContainsAny(host, ".:") && host != "localhost") {
		return imageSearch{}, fmt.Errorf("%s: name the registry, such as registry.example.com/project/*:v1.4.2", pattern)
	}
	repo, tag := rest, ""
	if i := strings.LastIndexAny(rest, ":@"); i > strings.LastIndex(rest, "/") {
		repo, tag = rest[:i], rest[i:]
	}
	before, after, ok := strings.Cut(repo, "*")
	if !ok || strings.Contains(after, "*") || strings.Contains(tag, "*") {
		return imageSearch{}, fmt.Errorf("%s: write one * in the repository, as in project/*:v1.4.2", pattern)
	}
	return imageSearch{
		host:    host,
		pattern: regexp.MustCompile("^" + regexp.QuoteMeta(before) + namePattern + regexp.QuoteMeta(after) + "$"),
		tag:     tag,
		shown:   repo,
	}, nil
}

// describe says where the search looked: "registry.example.com by tag v1.4.2".
func (s imageSearch) describe() string {
	return s.host + " by tag " + cmp.Or(strings.TrimLeft(s.tag, ":@"), "latest")
}

// findImages finds the images an image pattern names: the repositories of its
// registry that match it and have its tag, each reported under what * stood
// for. It asks the registry for its catalog once, then each matching
// repository for the tag. It returns them sorted, and where it looked.
func findImages(ctx context.Context, env *Env, pattern string, status func(string)) ([]imageSpec, string, error) {
	s, err := searchOf(pattern)
	if err != nil {
		return nil, "", err
	}
	if env.Registry == nil {
		return nil, "", errors.New("no registry client to find images")
	}
	status("listing the repositories of " + s.host)
	repos, err := env.Registry.Repositories(ctx, s.host)
	if err != nil {
		if fixOf(err) != "" {
			return nil, "", err
		}
		return nil, "", datasync.WithFix(fmt.Errorf("%w; %s may not list its repositories, as Docker Hub and GHCR do not", err, s.host),
			"name each image in full instead of using *")
	}
	var cands []imageSpec
	for _, r := range repos {
		if m := s.pattern.FindStringSubmatch(r); m != nil {
			cands = append(cands, imageSpec{Name: m[1], Ref: s.host + "/" + r + s.tag})
		}
	}
	tag := cmp.Or(strings.TrimLeft(s.tag, ":@"), "latest")
	status(fmt.Sprintf("checking %s for tag %s", display.Plural(len(cands), "repositories"), tag))
	has := make([]bool, len(cands))
	if err := parallel(ctx, len(cands), func(i int) error {
		ok, err := env.Registry.Exists(ctx, cands[i].Ref)
		has[i] = ok
		return err
	}); err != nil {
		return nil, "", err
	}
	var found []imageSpec
	for i, c := range cands {
		if has[i] {
			found = append(found, c)
		}
	}
	slices.SortFunc(found, func(a, b imageSpec) int { return strings.Compare(a.Name, b.Name) })
	if len(found) == 0 {
		return nil, "", datasync.WithFix(
			fmt.Errorf("no repository %s in %s has the tag %s (%d match the name)", s.shown, s.host, tag, len(cands)),
			"check the tag the images were pushed with")
	}
	return found, s.describe(), nil
}
