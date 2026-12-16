package update

import (
	"bytes"
	"testing"
)

func TestPublishedManifestExactBytes(t *testing.T) {
	s := newFakeSite(t)
	ctx := t.Context()
	if got, b, err := PublishedManifest(ctx, Beta); got != nil || b != nil || err != nil {
		t.Fatalf("no published beta: %v, %v, %v", got, b, err)
	}
	r := s.release("v9.0.0-beta.2", map[string][]byte{"database.bin": []byte("test data")}, "")
	s.manifest(Beta, r, "notes")
	got, b, err := PublishedManifest(ctx, Beta)
	if err != nil || got.Tag != r.Tag || !bytes.Equal(b, s.files[ManifestPath(Beta)]) {
		t.Fatalf("read: %v, %v", got, err)
	}
	s.put(ManifestPath(Stable), b)
	if got, b, err := PublishedManifest(ctx, Stable); err == nil || got != nil || b != nil {
		t.Fatal("returned bytes from wrong channel")
	}
}
