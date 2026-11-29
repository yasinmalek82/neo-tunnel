package provision

import (
	"context"
	"path/filepath"
	"testing"

	"neo-tunnel/internal/store"
)

// An unfinished effect is observable using only the persisted operation.
type resumableFileAdapter struct{ fileAdapter }

func (a resumableFileAdapter) Inspect(ctx context.Context, work Work) (Observation, error) {
	if observation, err := a.fileAdapter.Inspect(ctx, work); err == nil {
		return observation, nil
	}
	return Observation{}, nil
}

func (a resumableFileAdapter) Continue(ctx context.Context, work Work) error {
	return a.Activate(ctx, work)
}

func TestLocalContinuesUnverifiedIntent(t *testing.T) {
	dir := t.TempDir()
	receipt := reserveOperation(t, dir)
	s := store.New(dir, "iran")
	if err := s.Advance(t.Context(), receipt, store.Reserved, store.Applying); err != nil {
		t.Fatal(err)
	}
	a := resumableFileAdapter{fileAdapter{path: filepath.Join(dir, "effect"), generation: 1}}
	if err := (Local{Store: s, Adapter: a}).Resume(t.Context(), receipt); err != nil {
		t.Fatalf("continue recorded intent: %v", err)
	}
	snapshot, err := s.Read()
	if err != nil || snapshot.Operations[receipt.RequestID].Stage != store.Applied {
		t.Fatalf("stage after continuing intent: %+v (%v)", snapshot, err)
	}
}
