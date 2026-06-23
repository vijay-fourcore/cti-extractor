package image

import (
	"context"

	"github.com/FourCoreLabs/cti-extractor/pkg/ingest/content"
)

type Enricher interface {
	Enrich(ctx context.Context, sourceURL string, images []content.Image) ([]content.Image, error)
}

type NoopEnricher struct{}

func (NoopEnricher) Enrich(_ context.Context, _ string, images []content.Image) ([]content.Image, error) {
	return images, nil
}
