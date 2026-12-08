// Package registry reads images from container registries: credentials from the
// logins Podman and Docker saved, digest lookups, and the shared layer cache.
package registry

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"

	"github.com/jsnjack/secscan/internal/datasync"
)

// Platform is the platform secscan takes from a multi-platform image index.
var Platform = v1.Platform{OS: "linux", Architecture: "amd64"}

// Client reads images from registries. It is safe for concurrent use.
type Client struct {
	keychain authn.Keychain
	cache    *LayerCache
}

// New returns a client that caches layers in cacheDir. go-containerregistry's
// default keychain reads $REGISTRY_AUTH_FILE, $XDG_RUNTIME_DIR/containers/auth.json,
// ~/.config/containers/auth.json, and $DOCKER_CONFIG or ~/.docker/config.json.
func New(cacheDir string) *Client {
	return &Client{keychain: authn.DefaultKeychain, cache: NewLayerCache(cacheDir)}
}

// Cache returns the layer cache.
func (c *Client) Cache() *LayerCache { return c.cache }

// Image is one image found in a registry.
type Image struct {
	Ref      string   // the reference as given
	Repo     string   // registry/repository
	Digest   string   // digest of the platform's image manifest
	Image    v1.Image // reads layers through the cache
	Platform string
}

// Resolve finds the image a reference names, for Platform. It reads the manifest
// only; layers are downloaded when read. progress receives downloaded bytes.
func (c *Client) Resolve(ctx context.Context, ref string, progress func(int64)) (*Image, error) {
	r, err := name.ParseReference(ref)
	if err != nil {
		return nil, fmt.Errorf("parse image reference %q: %w", ref, err)
	}
	opts := []remote.Option{
		remote.WithContext(ctx),
		remote.WithAuthFromKeychain(c.keychain),
		remote.WithPlatform(Platform),
		remote.WithUserAgent("secscan"),
	}
	desc, err := remote.Get(r, opts...)
	if err != nil {
		return nil, explain(r, err)
	}
	img, err := desc.Image()
	if err != nil {
		return nil, fmt.Errorf("read image %s for %s: %w", ref, Platform.String(), explain(r, err))
	}
	digest, err := img.Digest()
	if err != nil {
		return nil, fmt.Errorf("read digest of %s: %w", ref, err)
	}
	return &Image{
		Ref:      ref,
		Repo:     r.Context().Name(),
		Digest:   digest.String(),
		Image:    &cachedImage{Image: img, cache: c.cache, progress: progress},
		Platform: Platform.String(),
	}, nil
}

// Size returns the compressed size of all layers of img.
func Size(img v1.Image) (int64, error) {
	layers, err := img.Layers()
	if err != nil {
		return 0, fmt.Errorf("list layers: %w", err)
	}
	var total int64
	for _, l := range layers {
		n, err := l.Size()
		if err != nil {
			return 0, fmt.Errorf("read layer size: %w", err)
		}
		total += n
	}
	return total, nil
}

// explain turns registry errors into errors that say what to do.
func explain(r name.Reference, err error) error {
	var te *transport.Error
	if errors.As(err, &te) {
		host := r.Context().RegistryStr()
		switch te.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return datasync.WithFix(fmt.Errorf("%d %s at %s: %w", te.StatusCode, http.StatusText(te.StatusCode), host, err), "run podman login "+host)
		case http.StatusNotFound:
			return fmt.Errorf("%s not found in the registry: %w", r.String(), ErrNotFound)
		}
	}
	return fmt.Errorf("read %s: %w", r.String(), err)
}

// ErrNotFound marks an image that the registry does not have.
var ErrNotFound = errors.New("image not found")
