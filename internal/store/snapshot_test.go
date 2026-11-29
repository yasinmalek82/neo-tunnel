package store

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"neo-tunnel/internal/domain"
)

func testPlan(request, owner string, revision uint64, address string) Plan {
	return Plan{
		RequestID: request, ServerID: "iran", OwnerID: owner, ExpectedRevision: revision, Generation: 1,
		ArtifactDigest: strings.Repeat("1", 64),
		Claims: []domain.Claim{{
			Purpose: "ingress", Listener: domain.Listener{
				Namespace: "host", Address: netip.MustParseAddr(address), Protocol: "tcp", Port: 17000,
			},
		}},
	}
}

func TestOneOwnerWinsConcurrentClaims(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	dir := t.TempDir()
	var workers sync.WaitGroup
	var winners atomic.Int32
	for index := range 100 {
		workers.Go(func() {
			s := New(dir, "iran")
			id := fmt.Sprintf("op-%03d", index)
			plan := testPlan(id, "tunnel-"+id, 0, "0.0.0.0")
			if _, err := s.Reserve(ctx, plan, plan.Digest()); err == nil {
				winners.Add(1)
			} else if !errors.Is(err, ErrStaleRevision) {
				t.Errorf("unexpected competing reservation: %v", err)
			}
		})
	}
	workers.Wait()
	snapshot, err := New(dir, "iran").Read()
	if err != nil || winners.Load() != 1 || snapshot.Revision != 1 || len(snapshot.Reservations) != 1 {
		t.Fatalf("durable winners=%d snapshot=%+v err=%v", winners.Load(), snapshot, err)
	}
}

func TestReservationReplayRetainsOwnershipAndRejectsChangedRequest(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	s := New(dir, "iran")
	plan := testPlan("op-1", "tunnel-a", 0, "0.0.0.0")
	first, err := s.Reserve(ctx, plan, plan.Digest())
	if err != nil {
		t.Fatal(err)
	}
	s = New(dir, "iran")
	replayed, err := s.Reserve(ctx, plan, plan.Digest())
	if err != nil || replayed != first {
		t.Fatalf("replay changed receipt: old=%+v new=%+v err=%v", first, replayed, err)
	}
	changed := testPlan("op-1", "tunnel-a", 0, "127.0.0.1")
	if _, err := s.Reserve(ctx, changed, changed.Digest()); !errors.Is(err, ErrRequestMismatch) {
		t.Fatalf("changed replay: %v", err)
	}
	competing := testPlan("op-2", "tunnel-b", 1, "127.0.0.1")
	_, err = s.Reserve(ctx, competing, competing.Digest())
	var conflict *PortConflict
	if !errors.As(err, &conflict) || conflict.OwnerID != "tunnel-a" {
		t.Fatalf("expected wildcard conflict with durable owner, got %v", err)
	}
}

func TestChangedPlanCannotReserve(t *testing.T) {
	s := New(t.TempDir(), "iran")
	plan := testPlan("op-1", "tunnel-a", 0, "0.0.0.0")
	digest := plan.Digest()
	plan.Claims[0].Listener.Port++
	if _, err := s.Reserve(t.Context(), plan, digest); !errors.Is(err, ErrPlanDigest) {
		t.Fatalf("plan changed after preview: %v", err)
	}
	snapshot, err := s.Read()
	if err != nil || snapshot.Revision != 0 || len(snapshot.Reservations) != 0 {
		t.Fatalf("rejected plan mutated state: %+v %v", snapshot, err)
	}
}

func TestUnknownResultKeepsReservationsAndRequiresCurrentFence(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	s := New(dir, "iran")
	plan := testPlan("op-1", "tunnel-a", 0, "127.0.0.1")
	receipt, err := s.Reserve(ctx, plan, plan.Digest())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Advance(ctx, receipt, Reserved, Applying); err != nil {
		t.Fatal(err)
	}
	if err := s.Advance(ctx, receipt, Reserved, Applying); !errors.Is(err, ErrStaleStage) {
		t.Fatalf("second executor acquired the same intent: %v", err)
	}
	s = New(dir, "iran")
	stale := receipt
	stale.Fence++
	if err := s.Advance(ctx, stale, Applying, Applied); !errors.Is(err, ErrStaleFence) {
		t.Fatalf("accepted stale work after reopening store: %v", err)
	}
	if err := s.Advance(ctx, receipt, Applying, OutcomeUnknown); err != nil {
		t.Fatal(err)
	}
	snapshot, err := s.Read()
	if err != nil || snapshot.Operations[receipt.RequestID].Stage != OutcomeUnknown ||
		len(snapshot.Reservations) != 1 || snapshot.Reservations[0].OwnerID != "tunnel-a" {
		t.Fatalf("lost intent or ownership on an unknown result: %+v (%v)", snapshot, err)
	}
}

func TestSnapshotAcrossSystemRestart(t *testing.T) {
	phase := os.Getenv("NEO_TEST_RESTART_PHASE")
	if phase == "" {
		t.Skip("requires the two-phase isolated restart lab")
	}
	s := New(os.Getenv("NEO_TEST_RESTART_STATE"), "iran")
	plan := testPlan("op-1", "tunnel-a", 0, "0.0.0.0")
	switch phase {
	case "prepare":
		receipt, err := s.Reserve(t.Context(), plan, plan.Digest())
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Advance(t.Context(), receipt, Reserved, Applying); err != nil {
			t.Fatal(err)
		}
		if err := s.Advance(t.Context(), receipt, Applying, OutcomeUnknown); err != nil {
			t.Fatal(err)
		}
	case "check":
		snapshot, err := s.Read()
		if err != nil || snapshot.Revision != 3 || len(snapshot.Reservations) != 1 ||
			snapshot.Operations[plan.RequestID].Stage != OutcomeUnknown {
			t.Fatalf("lost pending state or ownership after restart: %+v (%v)", snapshot, err)
		}
		retry := testPlan("op-2", "tunnel-b", snapshot.Revision, "127.0.0.1")
		_, err = s.Reserve(t.Context(), retry, retry.Digest())
		var conflict *PortConflict
		if !errors.As(err, &conflict) || conflict.OwnerID != "tunnel-a" {
			t.Fatalf("expected the surviving owner to block a competing claim: %v", err)
		}
	default:
		t.Fatalf("unexpected restart phase %q", phase)
	}
}

func TestOutboundPeerOwnsOperationWithoutListener(t *testing.T) {
	s := New(t.TempDir(), "iran")
	plan := testPlan("outbound", "owner", 0, "127.0.0.1")
	plan.Claims = nil
	if _, err := s.Reserve(t.Context(), plan, plan.Digest()); !errors.Is(err, ErrInvalidPlan) {
		t.Fatalf("untyped empty listener set: %v", err)
	}
	plan.Kind = CreatePeer
	receipt, err := s.Reserve(t.Context(), plan, plan.Digest())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Advance(t.Context(), receipt, Reserved, Reverting); err != nil {
		t.Fatal(err)
	}
	if err := s.Advance(t.Context(), receipt, Reverting, Applying); err == nil {
		t.Fatal("activation allowed after durable abort intent")
	}
	snapshot, err := s.Read()
	if err != nil || len(snapshot.Reservations) != 0 || snapshot.Operations["outbound"].Kind != CreatePeer {
		t.Fatalf("missing outbound ownership: %+v, %v", snapshot, err)
	}
}
