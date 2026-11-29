package provision

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"neo-tunnel/internal/domain"
	"neo-tunnel/internal/store"
)

// fileAdapter leaves a durable effect that a new reconciler can inspect.
type fileAdapter struct {
	path         string
	disconnect   bool
	inspectErr   error
	generation   uint64
	fencedAbsent bool
}

func (a fileAdapter) Activate(_ context.Context, work Work) error {
	file, err := os.OpenFile(a.path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err := file.WriteString(work.Operation.ArtifactDigest); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if a.disconnect {
		return errors.New("activation reply was lost")
	}
	return nil
}

func (a fileAdapter) Inspect(_ context.Context, work Work) (Observation, error) {
	if a.inspectErr != nil {
		return Observation{}, a.inspectErr
	}
	raw, err := os.ReadFile(a.path)
	if os.IsNotExist(err) && a.fencedAbsent {
		return Observation{State: FencedAbsent, Fence: work.Operation.Receipt.Fence}, nil
	}
	if err != nil {
		return Observation{}, err
	}
	return Observation{
		State: Present, Generation: a.generation, Digest: string(raw), Fence: work.Operation.Receipt.Fence,
	}, nil
}

func reserveOperation(t *testing.T, root string) store.Receipt {
	t.Helper()
	plan := store.Plan{ServerID: "iran", OwnerID: "tunnel-a", RequestID: "request-a", Generation: 1,
		ArtifactDigest: strings.Repeat("a", 64),
		Claims: []domain.Claim{{Purpose: "ingress", Listener: domain.Listener{
			Namespace: "host", Protocol: "tcp", Address: netip.MustParseAddr("127.0.0.1"), Port: 15443,
		}}}}
	receipt, err := store.New(root, "iran").Reserve(t.Context(), plan, plan.Digest())
	if err != nil {
		t.Fatal(err)
	}
	return receipt
}

func TestLocalResumeInspectsDurableEffectAfterLostReply(t *testing.T) {
	dir := t.TempDir()
	receipt := reserveOperation(t, dir)
	effect := filepath.Join(dir, "effect")
	adapter := fileAdapter{path: effect, disconnect: true, inspectErr: errors.New("temporarily unavailable")}
	first := Local{Store: store.New(dir, "iran"), Adapter: adapter}
	if err := first.Resume(t.Context(), receipt); !errors.Is(err, ErrUnresolved) {
		t.Fatalf("unknown result must be retained: %v", err)
	}
	snapshot, err := first.Store.Read()
	if err != nil || snapshot.Operations[receipt.RequestID].Stage != store.OutcomeUnknown || len(snapshot.Reservations) != 1 {
		t.Fatalf("unknown result lost its journal or reservation: %+v (%v)", snapshot, err)
	}
	reopened := Local{Store: store.New(dir, "iran"), Adapter: fileAdapter{path: effect, generation: 1}}
	if err := reopened.Resume(t.Context(), receipt); err != nil {
		t.Fatal(err)
	}
	snapshot, err = reopened.Store.Read()
	if err != nil || snapshot.Operations[receipt.RequestID].Stage != store.Applied || len(snapshot.Reservations) != 1 {
		t.Fatalf("effect was not reconciled: %+v (%v)", snapshot, err)
	}
}

func TestLocalResumeReleasesOnlyAfterFencedAbsence(t *testing.T) {
	dir := t.TempDir()
	receipt := reserveOperation(t, dir)
	s := store.New(dir, "iran")
	if err := s.Advance(t.Context(), receipt, store.Reserved, store.Applying); err != nil {
		t.Fatal(err)
	}
	effect := filepath.Join(dir, "effect")
	r := Local{Store: s, Adapter: fileAdapter{path: effect}}
	if err := r.Resume(t.Context(), receipt); !errors.Is(err, ErrUnresolved) {
		t.Fatalf("unverified absence must remain unresolved: %v", err)
	}
	r.Adapter = fileAdapter{path: effect, fencedAbsent: true}
	if err := r.Resume(t.Context(), receipt); err != nil {
		t.Fatal(err)
	}
	snapshot, err := s.Read()
	if err != nil || snapshot.Operations[receipt.RequestID].Stage != store.Reverted || len(snapshot.Reservations) != 0 {
		t.Fatalf("reversion failed to release the verified absent resource: %+v (%v)", snapshot, err)
	}
}
