package acquire

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDetectorDetectsByExtension(t *testing.T) {
	detector := NewDetector(nil)

	got, err := detector.Detect(context.Background(), "https://example.com/report.pdf")
	if err != nil {
		t.Fatalf("Detect() error = %v", err)
	}
	if got != FileTypePDF {
		t.Fatalf("Detect() = %q, want %q", got, FileTypePDF)
	}
}

func TestDetectorDetectsByContentType(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	got, err := NewDetector(server.Client()).Detect(context.Background(), server.URL+"/article")
	if err != nil {
		t.Fatalf("Detect() error = %v", err)
	}
	if got != FileTypeHTML {
		t.Fatalf("Detect() = %q, want %q", got, FileTypeHTML)
	}
}
