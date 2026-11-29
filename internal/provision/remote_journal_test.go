package provision

import (
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"neo-tunnel/internal/domain"
	"neo-tunnel/internal/store"
)

func TestRemoteJournalReadsLargestPreparedIntent(t *testing.T) {
	controller := RemoteTrust{RemoteNode{"iran", "iran-01"}, strings.Repeat("a", 64)}
	peer := RemoteTrust{RemoteNode{"peer", "peer-01"}, strings.Repeat("b", 64)}
	c := RemoteClient{config: RemoteClientConfig{StateDir: filepath.Join(t.TempDir(), "remote"), Peer: peer, Node: controller.Node}, identity: controller}
	plan := store.Plan{ServerID: "peer", OwnerID: "owner", RequestID: "request", Generation: 1,
		ArtifactDigest: strings.Repeat("c", 64)}
	for i := range 256 {
		plan.Claims = append(plan.Claims, domain.Claim{Purpose: strings.Repeat("p", 96), Listener: domain.Listener{
			Namespace: strings.Repeat("n", 96), Protocol: "tcp",
			Address: netip.MustParseAddr("2001:db8:abcd:1f2e:33a4:44b0:55c0:66e1"), Port: uint16(10000 + i),
		}})
	}
	digest := plan.Digest()
	if err := plan.Validate(digest); err != nil {
		t.Fatal(err)
	}
	request := PrepareRequest{Target: peer.Node, Plan: plan, PlanDigest: digest}
	if _, err := c.record(t.Context(), plan.RequestID, request, nil); err != nil {
		t.Fatal(err)
	}
	proof := PreparedReservation{Peer: peer.Node, Controller: controller.Node, Claims: plan.Claims,
		Operation: store.Operation{OwnerID: plan.OwnerID, Generation: 1, ArtifactDigest: plan.ArtifactDigest,
			Stage: store.Reserved, Receipt: store.Receipt{RequestID: "request", PlanDigest: digest, Revision: 1, Fence: 1}}}
	if _, err := c.record(t.Context(), plan.RequestID, request, &proof); err != nil {
		t.Fatal(err)
	}
	reopened, err := c.Status(t.Context(), plan.RequestID)
	if err != nil || reopened.Outcome != RemotePrepared || reopened.Prepared == nil || len(reopened.Prepared.Claims) != 256 {
		t.Fatalf("reopen full-size durable receipt: outcome=%s (%v)", reopened.Outcome, err)
	}
}
