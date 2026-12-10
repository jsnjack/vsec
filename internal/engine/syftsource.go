package engine

import (
	"context"
	"sync"

	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
)

// syftSource is a Syft source and the Syft runs on it that are still going.
// Syft walks a directory without looking at the context, which takes seconds
// on a host, so createSBOM returns at a cancel while Syft goes on.
type syftSource struct {
	source.Source
	runs sync.WaitGroup
}

// openSource opens location as Syft's GetSource does.
func openSource(ctx context.Context, location string, cfg *syft.GetSourceConfig) (*syftSource, error) {
	src, err := syft.GetSource(ctx, location, cfg)
	if err != nil {
		return nil, err
	}
	return &syftSource{Source: src}, nil
}

// createSBOM runs syft.CreateSBOM on s and returns ctx's error as soon as ctx
// is cancelled. A cataloguing run that ctx cancels returns an empty SBOM
// without an error, which would read as a host with no packages.
func (s *syftSource) createSBOM(ctx context.Context, cfg *syft.CreateSBOMConfig) (*sbom.SBOM, error) {
	type result struct {
		s   *sbom.SBOM
		err error
	}
	done := make(chan result, 1)
	s.runs.Add(1)
	go func() {
		defer s.runs.Done()
		out, err := syft.CreateSBOM(ctx, s.Source, cfg)
		done <- result{out, err}
	}()
	select {
	case r := <-done:
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return r.s, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// close closes s once Syft is done with it, in the background after a cancel:
// Syft's sources hold a lock for the whole walk that Close waits for, and
// Close writes fields that CreateSBOM reads without it.
func (s *syftSource) close(ctx context.Context) {
	if ctx.Err() == nil {
		s.runs.Wait()
		closeLogged(s.Source)
		return
	}
	go func() {
		s.runs.Wait()
		closeLogged(s.Source)
	}()
}
