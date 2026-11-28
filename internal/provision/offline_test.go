package provision

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"neo-tunnel/internal/domain"
	"neo-tunnel/internal/store"
)

func TestOfflinePlanRequiresSignatureIncarnationAndFreshRevision(t *testing.T) {
	public, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	base := OfflineManifest{
		Version: 1, ServerID: "iran", Incarnation: "boot-1",
		IssuedAt: now, ExpiresAt: now.Add(time.Minute),
		Plan: store.Plan{RequestID: "offline-1", ServerID: "iran", OwnerID: "tunnel-a",
			Generation: 1, ArtifactDigest: strings.Repeat("1", 64),
			Claims: []domain.Claim{{Purpose: "ingress", Listener: domain.Listener{
				Namespace: "host", Protocol: "tcp", Address: netip.MustParseAddr("127.0.0.1"), Port: 15443,
			}}},
		},
	}
	for _, tc := range []struct {
		name    string
		change  func(*OfflineManifest)
		tamper  bool
		advance bool
		want    error
	}{
		{"wrong incarnation", func(m *OfflineManifest) { m.Incarnation = "boot-2" }, false, false, ErrOfflineTarget},
		{"wrong server", func(m *OfflineManifest) { m.ServerID = "foreign" }, false, false, ErrOfflineTarget},
		{"expired", func(m *OfflineManifest) { m.IssuedAt = now.Add(-time.Hour); m.ExpiresAt = now.Add(-time.Minute) }, false, false, ErrOfflineExpiry},
		{"changed claim", nil, true, false, ErrOfflineSignature},
		{"old revision", nil, false, true, store.ErrStaleRevision},
		{"valid", nil, false, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manifest := base
			manifest.Plan.Claims = append([]domain.Claim(nil), base.Plan.Claims...)
			if tc.change != nil {
				tc.change(&manifest)
			}
			bundle, err := SignOffline(manifest, secret)
			if err != nil {
				t.Fatal(err)
			}
			if tc.tamper {
				bundle.Manifest.Plan.Claims[0].Listener.Port++
			}
			s := store.New(t.TempDir(), "iran")
			if tc.advance {
				snapshot := testPlanForRevision(base.Plan)
				if _, err := s.Reserve(t.Context(), snapshot, snapshot.Digest()); err != nil {
					t.Fatal(err)
				}
			}
			_, err = acceptOffline(t.Context(), s, "iran", "boot-1", public, bundle, now)
			if !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
			snapshot, err := s.Read()
			if err != nil {
				t.Fatal(err)
			}
			_, applied := snapshot.Operations[base.Plan.RequestID]
			if applied != (tc.want == nil) {
				t.Fatalf("unexpected reservation state: %+v", snapshot)
			}
		})
	}
}

func testPlanForRevision(base store.Plan) store.Plan {
	base.RequestID, base.OwnerID = "existing-operation", "other-tunnel"
	base.Claims = append([]domain.Claim(nil), base.Claims...)
	base.Claims[0].Listener.Port++
	return base
}
