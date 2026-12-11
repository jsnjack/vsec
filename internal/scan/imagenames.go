package scan

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/target"
)

// imageSpec is one image to read: the name findings are reported under, and
// its reference.
type imageSpec struct {
	Name string
	Ref  string
}

// findImages finds the images an image pattern names: the repositories of its
// registry that match it and have its tag, each reported under what * stood
// for. It asks the registry for its catalog once, then each matching
// repository for the tag. It returns them sorted, and where it looked.
func findImages(ctx context.Context, env *Env, pattern string, status func(string)) ([]imageSpec, string, error) {
	p, err := target.ParsePattern(pattern)
	if err != nil {
		return nil, "", err
	}
	if env.Registry == nil {
		return nil, "", errors.New("no registry client to find images")
	}
	status("listing the repositories of " + p.Host)
	repos, err := env.Registry.Repositories(ctx, p.Host)
	if err != nil {
		if fixOf(err) != "" {
			return nil, "", err
		}
		return nil, "", datasync.WithFix(fmt.Errorf("%w; %s may not list its repositories, as Docker Hub and GHCR do not", err, p.Host),
			"name each image in full instead of using *")
	}
	var cands []imageSpec
	for _, r := range repos {
		if name, ok := p.Match(r); ok {
			cands = append(cands, imageSpec{Name: name, Ref: p.Host + "/" + r + ":" + p.Tag})
		}
	}
	status(fmt.Sprintf("checking %s for tag %s", display.Plural(len(cands), "repositories"), p.Tag))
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
			fmt.Errorf("no repository %s in %s has the tag %s (%d match the name)", p.Repo, p.Host, p.Tag, len(cands)),
			"check the tag the images were pushed with")
	}
	return found, p.Host + " by tag " + p.Tag, nil
}
