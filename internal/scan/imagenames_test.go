package scan

import (
	"context"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	ggcrname "github.com/google/go-containerregistry/pkg/name"
	ggcrregistry "github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/jsnjack/vsec/internal/registry"
)

// A release's images are the repositories that match the template and have
// the release's tag: an image built but not released lacks the tag.
func TestFindImages(t *testing.T) {
	srv := httptest.NewServer(ggcrregistry.New())
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "http://")
	for _, ref := range []string{
		"project/web-production:v1.4.2", "project/api-production:v1.4.2",
		"project/docs-production:0e82cce", // built from the commit, never released
		"project/web-staging:v1.4.2",      // another repository
		"other/x-production:v1.4.2",
	} {
		img, err := random.Image(64, 1)
		if err != nil {
			t.Fatal(err)
		}
		r, err := ggcrname.ParseReference(host + "/" + ref)
		if err != nil {
			t.Fatal(err)
		}
		if err := remote.Write(r, img); err != nil {
			t.Fatal(err)
		}
	}
	env := &Env{Registry: registry.New(t.TempDir())}
	var steps []string
	got, where, err := findImages(context.Background(), env, host+"/project/*-production:v1.4.2", func(s string) { steps = append(steps, s) })
	if err != nil {
		t.Fatal(err)
	}
	want := []imageSpec{{"api", host + "/project/api-production:v1.4.2"}, {"web", host + "/project/web-production:v1.4.2"}}
	if !reflect.DeepEqual(got, want) || where != host+" by tag v1.4.2" {
		t.Errorf("found %v in %q, want %v", got, where, want)
	}
	if len(steps) != 2 || !strings.Contains(steps[1], "3 repositories for tag v1.4.2") {
		t.Errorf("status %q, want the catalog, then 3 repositories checked", steps)
	}
	_, _, err = findImages(context.Background(), env, host+"/project/*-production:v9.9", func(string) {})
	if err == nil || !strings.Contains(err.Error(), "no repository project/*-production") {
		t.Errorf("a tag no image has: error %v", err)
	}
}

func TestSearchOf(t *testing.T) {
	s, err := searchOf("r.example.com/p/*-production:abcdef0")
	if err != nil {
		t.Fatal(err)
	}
	if s.host != "r.example.com" || s.tag != ":abcdef0" || !s.pattern.MatchString("p/web-production") || s.pattern.MatchString("p/web-staging") {
		t.Errorf("search %+v", s)
	}
	if got := s.describe(); got != "r.example.com by tag abcdef0" {
		t.Errorf("describe = %q", got)
	}
	for pattern, want := range map[string]string{
		"acme/*:v1":                 "name the registry",
		"r.example.com/p/app:*":     "write one * in the repository",
		"r.example.com/*/*-prod:v1": "write one * in the repository",
	} {
		if _, err := searchOf(pattern); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("searchOf(%s) = %v, want %q", pattern, err, want)
		}
	}
}
