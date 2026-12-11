package scan

import (
	"context"
	"io"
	"testing"

	"github.com/jsnjack/vsec/internal/config"
	"github.com/jsnjack/vsec/internal/datasync"
	"github.com/jsnjack/vsec/internal/display"
	"github.com/jsnjack/vsec/internal/target"
)

// A repository address git would read as an option, or a ref it would read as
// a pattern, fails with a fix that names the form to give, never with a git
// command to run on it.
func TestFetchRepoRefusesArguments(t *testing.T) {
	ctx := context.Background()
	url := remoteRepo(t, "")
	env := &Env{Config: &config.Config{}, Display: display.New(io.Discard), CacheDir: t.TempDir()}
	cases := []struct{ name, repo, ref, fix string }{
		{"an option as the address", "--upload-pack=touch /nonexistent;x://h/p", "v1", "give the repository as host/path, an SSH address or a URL"},
		{"a pattern as the ref", url, "v*", "give one tag, branch or full commit"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := fetchRepo(ctx, env, target.Target{Kind: target.Repo, Input: c.repo + "@" + c.ref, Repo: c.repo, Ref: c.ref})
			if err == nil || datasync.FixOf(err) != c.fix {
				t.Errorf("fetchRepo error %v, fix %q; want the fix %q", err, datasync.FixOf(err), c.fix)
			}
		})
	}
}
