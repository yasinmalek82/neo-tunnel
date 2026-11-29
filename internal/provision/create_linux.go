package provision

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"

	"neo-tunnel/internal/canary"
	"neo-tunnel/internal/durable"
	"neo-tunnel/internal/store"
)

type CreateStatus struct {
	RequestID string        `json:"request_id"`
	Result    string        `json:"result"`
	Iran      store.Receipt `json:"iran_receipt"`
	Peer      store.Receipt `json:"peer_receipt"`
	IranStage store.Stage   `json:"iran_stage,omitempty"`
	PeerStage store.Stage   `json:"peer_stage,omitempty"`
}

type createIntent struct {
	Version     int            `json:"version"`
	Controller  RemoteTrust    `json:"controller"`
	Peer        RemoteTrust    `json:"peer"`
	Endpoint    string         `json:"endpoint"`
	Machine     string         `json:"machine"`
	Manifest    string         `json:"manifest"`
	Ingress     netip.AddrPort `json:"ingress"`
	IranPlan    store.Plan     `json:"iran_plan"`
	PeerPlan    PeerPlan       `json:"peer_plan"`
	PeerAttempt bool           `json:"peer_attempt"`
	Aborting    bool           `json:"aborting"`
	WasReady    bool           `json:"was_ready"`
	Status      CreateStatus   `json:"status"`
}

type CreateController struct {
	system Systemd
	client *RemoteClient
}

func OpenCreateController(client *RemoteClient) (CreateController, error) {
	system, err := OpenSystemd()
	if err != nil {
		return CreateController{}, err
	}
	if system.inventory.ServerID != client.config.Node.ServerID {
		return CreateController{}, errors.New("controller identity differs from host inventory")
	}
	return CreateController{system, client}, nil
}

func (c CreateController) Start(ctx context.Context, manifestPath string, peer PeerPlan) (CreateStatus, error) {
	if !filepath.IsAbs(manifestPath) || filepath.Clean(manifestPath) != manifestPath {
		return CreateStatus{}, errors.New("expected an absolute private Iran manifest path")
	}
	m, err := readCreateManifest(manifestPath)
	if err != nil {
		return CreateStatus{}, err
	}
	if peer.Target != c.client.config.Peer.Node || peer.Plan.ServerID != peer.Target.ServerID ||
		peer.Plan.Kind != store.CreatePeer || peer.Plan.RequestID != m.RequestID || peer.Plan.OwnerID != m.OwnerID ||
		peer.Carrier != m.Control || peer.ProxyPort != m.ProxyPort || peer.Plan.Validate(peer.Plan.Digest()) != nil {
		return CreateStatus{}, errors.New("peer plan does not match the Iran manifest and pinned peer")
	}
	path, unlock, err := c.lockCreate(ctx, m.RequestID, true)
	if err != nil {
		return CreateStatus{}, err
	}
	defer unlock()
	intent, err := c.load(path, m.RequestID)
	existing := err == nil
	if errors.Is(err, os.ErrNotExist) {
		plan, planErr := c.system.Plan(ctx, m)
		if planErr != nil {
			return CreateStatus{}, planErr
		}
		intent = createIntent{Version: 1, Controller: c.client.identity, Peer: c.client.config.Peer,
			Endpoint: c.client.url.String(), Machine: c.system.machineID, Manifest: manifestPath, Ingress: m.Ingress,
			IranPlan: plan, PeerPlan: peer, Status: CreateStatus{RequestID: m.RequestID, Result: "Pending"}}
		err = writeRemoteFile(path, intent)
	}
	if err != nil {
		return CreateStatus{}, err
	}
	if intent.Manifest != manifestPath || intent.Ingress != m.Ingress || intent.PeerPlan.Plan.Digest() != peer.Plan.Digest() ||
		intent.PeerPlan.Carrier != peer.Carrier || intent.PeerPlan.ProxyPort != peer.ProxyPort {
		return intent.Status, store.ErrRequestMismatch
	}
	if existing {
		bundle, err := c.system.bundle(m)
		if err != nil {
			return intent.Status, err
		}
		if c.system.plan(bundle, intent.IranPlan.ExpectedRevision).Digest() != intent.IranPlan.Digest() {
			return intent.Status, store.ErrRequestMismatch
		}
	}
	return c.reconcile(ctx, path, intent, false)
}

func (c CreateController) Run(ctx context.Context, verb, request string) (CreateStatus, error) {
	path, unlock, err := c.lockCreate(ctx, request, false)
	if err != nil {
		return CreateStatus{}, err
	}
	defer unlock()
	intent, err := c.load(path, request)
	if err != nil {
		return CreateStatus{}, err
	}
	if verb == "status" {
		return intent.Status, nil
	}
	return c.reconcile(ctx, path, intent, verb == "abort")
}

func (c CreateController) lockCreate(ctx context.Context, id string, create bool) (string, func(), error) {
	if !localName.MatchString(id) {
		return "", nil, store.ErrInvalidPlan
	}
	dir := filepath.Join(localState, "creates")
	if create {
		if err := secureMkdir(localState); err != nil {
			return "", nil, err
		}
		if err := secureMkdir(dir); err != nil {
			return "", nil, err
		}
	} else if err := trustedPath(dir, true, 0077); err != nil {
		return "", nil, err
	}
	unlock, err := durable.Lock(ctx, filepath.Join(dir, id+".lock"))
	return filepath.Join(dir, id+".json"), unlock, err
}

func (c CreateController) load(path, id string) (createIntent, error) {
	var intent createIntent
	if err := readRemoteFile(path, &intent); err != nil {
		return intent, err
	}
	if intent.Version != 1 || intent.Controller != c.client.identity || intent.Peer != c.client.config.Peer ||
		intent.Endpoint != c.client.url.String() || intent.Machine != c.system.machineID ||
		intent.IranPlan.RequestID != id || intent.IranPlan.Kind != store.CreateIngress || intent.Status.RequestID != id ||
		intent.PeerPlan.Target != c.client.config.Peer.Node || intent.PeerPlan.Plan.RequestID != id ||
		intent.PeerPlan.Plan.Kind != store.CreatePeer || intent.PeerPlan.Plan.ServerID != intent.PeerPlan.Target.ServerID ||
		intent.IranPlan.Validate(intent.IranPlan.Digest()) != nil || intent.PeerPlan.Plan.Validate(intent.PeerPlan.Plan.Digest()) != nil ||
		(intent.Status.Iran != (store.Receipt{}) && !matchingReceipt(intent.IranPlan, intent.Status.Iran)) ||
		(intent.Status.Peer != (store.Receipt{}) && !matchingReceipt(intent.PeerPlan.Plan, intent.Status.Peer)) {
		return intent, errors.New("create journal does not match operation or identities")
	}
	return intent, durable.ConfirmReplacement(filepath.Dir(path))
}

func (c CreateController) reconcile(ctx context.Context, path string, intent createIntent, abort bool) (CreateStatus, error) {
	if abort && intent.WasReady {
		return intent.Status, errors.New("abort is restricted to creation before Ready")
	}
	if intent.Status.Result == "Aborted" {
		if abort {
			return intent.Status, nil
		}
		return intent.Status, errors.New("creation was aborted")
	}
	if abort {
		intent.Aborting = true
		intent.Status.Result = "Aborting"
		if err := writeRemoteFile(path, intent); err != nil {
			return intent.Status, err
		}
	}
	var err error
	if intent.Aborting {
		err = c.finishAbort(ctx, path, &intent)
	} else {
		err = c.finishCreate(ctx, path, &intent)
	}
	if err != nil && !intent.Aborting {
		intent.Status.Result = "OutcomeUnknown"
	}
	return intent.Status, errors.Join(err, writeRemoteFile(path, intent))
}

func (c CreateController) finishCreate(ctx context.Context, path string, intent *createIntent) error {
	if intent.Status.Peer == (store.Receipt{}) {
		caps, err := c.client.Capabilities(ctx)
		if err != nil {
			return err
		}
		for _, action := range []RemoteAction{RemotePrepare, RemoteInspect, RemoteActivate, RemoteAbort} {
			if !slices.Contains(caps.Operations, action) {
				return fmt.Errorf("peer does not advertise %s", action)
			}
		}
	}
	if intent.Status.Iran == (store.Receipt{}) {
		receipt, err := c.reserveIran(ctx, *intent)
		if err != nil {
			return err
		}
		intent.Status.Iran, intent.Status.IranStage = receipt, store.Reserved
		if err := writeRemoteFile(path, *intent); err != nil {
			return err
		}
	}
	if !intent.PeerAttempt {
		intent.PeerAttempt = true
		if err := writeRemoteFile(path, *intent); err != nil {
			intent.PeerAttempt = false
			return err
		}
	}
	reply, err := c.inspectPeer(ctx, *intent, true)
	if err != nil {
		return err
	}
	intent.Status.Peer, intent.Status.PeerStage = reply.Operation.Receipt, reply.Operation.Stage
	if err := writeRemoteFile(path, *intent); err != nil {
		return err
	}
	if reply.Operation.Stage == store.Reverted || reply.Operation.Stage == store.Reverting {
		return store.ErrStaleStage
	}
	if reply.Operation.Stage != store.Applied || reply.Observation != "Present" {
		if err := c.system.verifyIngress(ctx, intent.Status.Iran); err != nil {
			return err
		}
		reply, err = c.runPeerAction(ctx, *intent, RemoteActivate)
		if err != nil {
			return err
		}
		intent.Status.PeerStage = reply.Operation.Stage
		if reply.Operation.Stage != store.Applied || reply.Observation != "Present" {
			return ErrUnresolved
		}
	}
	report, err := c.operateIran(ctx, intent.Status.Iran, false)
	intent.Status.IranStage = report.Stage
	if err != nil || report.Result != store.Applied {
		return errors.Join(ErrUnresolved, err)
	}
	if err := canary.CheckEcho(ctx, intent.Ingress); err != nil {
		return fmt.Errorf("end-to-end probe: %w", err)
	}
	// Ready is a terminal restriction for abort even if a later probe fails.
	intent.Status.Result, intent.WasReady = "Ready", true
	return nil
}

func (c CreateController) finishAbort(ctx context.Context, path string, intent *createIntent) error {
	if intent.PeerAttempt {
		reply, err := c.inspectPeer(ctx, *intent, false)
		var remote *RemoteError
		if errors.As(err, &remote) && remote.Code == "request_not_found" && intent.Status.Peer == (store.Receipt{}) {
			// Fence a possible late Prepare by first materializing the same
			// reservation. A stale revision proves that it cannot arrive later.
			reply, err = c.preparePeer(ctx, *intent)
			if errors.As(err, &remote) && remote.Code == "stale_revision" {
				err = nil
			}
		}
		if err != nil {
			return err
		}
		if reply.Operation.Receipt != (store.Receipt{}) {
			intent.Status.Peer, intent.Status.PeerStage = reply.Operation.Receipt, reply.Operation.Stage
			if err := writeRemoteFile(path, *intent); err != nil {
				return err
			}
			if reply.Operation.Stage != store.Reverted || reply.Observation != "FencedAbsent" {
				reply, err = c.runPeerAction(ctx, *intent, RemoteAbort)
				if err != nil || reply.Operation.Stage != store.Reverted || reply.Observation != "FencedAbsent" {
					return errors.Join(ErrUnresolved, err)
				}
				intent.Status.PeerStage = reply.Operation.Stage
			}
		}
	}
	snapshot, err := c.system.store.Read()
	if err != nil {
		return err
	}
	if op, ok := snapshot.Operations[intent.Status.RequestID]; ok {
		if !matchingReceipt(intent.IranPlan, op.Receipt) {
			return store.ErrStaleFence
		}
		intent.Status.Iran = op.Receipt
		report, err := c.operateIran(ctx, op.Receipt, true)
		if err != nil || report.Result != store.Reverted {
			return errors.Join(ErrUnresolved, err)
		}
		intent.Status.IranStage = report.Stage
	} else if intent.Status.Iran != (store.Receipt{}) {
		return store.ErrStaleFence
	}
	intent.Status.Result = "Aborted"
	return nil
}

func (c CreateController) reserveIran(ctx context.Context, intent createIntent) (store.Receipt, error) {
	unlock, err := c.system.lock(ctx)
	if err != nil {
		return store.Receipt{}, err
	}
	defer unlock()
	snapshot, err := c.system.store.Read()
	if err != nil {
		return store.Receipt{}, err
	}
	if op, ok := snapshot.Operations[intent.Status.RequestID]; ok {
		if !matchingReceipt(intent.IranPlan, op.Receipt) {
			return store.Receipt{}, store.ErrRequestMismatch
		}
		return op.Receipt, c.system.store.ConfirmOperation(ctx, op)
	}
	m, err := readCreateManifest(intent.Manifest)
	if err != nil {
		return store.Receipt{}, err
	}
	return c.system.reserve(ctx, m, intent.IranPlan)
}

func readCreateManifest(path string) (Manifest, error) {
	if err := trustedPath(path, false, 0077); err != nil {
		return Manifest{}, err
	}
	m, err := DecodeLocalJSON[Manifest](path)
	if err != nil || m.kind() != store.CreateIngress {
		return Manifest{}, errors.Join(store.ErrInvalidPlan, err)
	}
	return m, nil
}

func (c CreateController) operateIran(ctx context.Context, receipt store.Receipt, abort bool) (LocalReport, error) {
	unlock, err := c.system.lock(ctx)
	if err != nil {
		return LocalReport{}, err
	}
	defer unlock()
	_, op, err := c.system.createOperation(ctx, receipt, store.CreateIngress)
	if err != nil {
		return LocalReport{}, err
	}
	if abort {
		if err := c.system.abortCreate(ctx, receipt, store.CreateIngress); err != nil {
			return LocalReport{}, err
		}
		return c.system.InspectRequest(ctx, receipt.RequestID)
	}
	if op.Stage == store.Reverting || op.Stage == store.Reverted {
		return LocalReport{}, store.ErrStaleStage
	}
	return c.system.resume(ctx, receipt)
}

func (c CreateController) inspectPeer(ctx context.Context, intent createIntent, retryMissing bool) (executionEvidence, error) {
	plan := intent.PeerPlan.Plan
	reply, err := c.peerCall(ctx, intent, RemoteInspect, InspectRequest{intent.PeerPlan.Target, plan.RequestID, plan.Digest()})
	var remote *RemoteError
	if retryMissing && intent.Status.Peer == (store.Receipt{}) &&
		errors.As(err, &remote) && remote.Code == "request_not_found" {
		return c.preparePeer(ctx, intent)
	}
	return reply, err
}

func (c CreateController) preparePeer(ctx context.Context, intent createIntent) (executionEvidence, error) {
	plan := intent.PeerPlan.Plan
	return c.peerCall(ctx, intent, RemotePrepare, PrepareRequest{intent.PeerPlan.Target, plan, plan.Digest()})
}

func (c CreateController) runPeerAction(ctx context.Context, intent createIntent, action RemoteAction) (executionEvidence, error) {
	// The agent and controller use bounded RPCs. A broker can finish after
	// the HTTP timeout, so resolve such a response through the same receipt.
	reply, err := c.peerCall(ctx, intent, action, executionRequest{intent.PeerPlan.Target, intent.Status.Peer})
	if err != nil {
		if observed, inspectErr := c.inspectPeer(ctx, intent, false); inspectErr == nil {
			if action == RemoteActivate && observed.Operation.Stage == store.Applied && observed.Observation == "Present" ||
				action == RemoteAbort && observed.Operation.Stage == store.Reverted && observed.Observation == "FencedAbsent" {
				return observed, nil
			}
		}
	}
	return reply, err
}

func (c CreateController) peerCall(ctx context.Context, intent createIntent, action RemoteAction, payload any) (executionEvidence, error) {
	var reply executionEvidence
	if err := c.client.call(ctx, action, payload, &reply); err != nil {
		return reply, err
	}
	op, plan := reply.Operation, intent.PeerPlan.Plan
	switch op.Stage {
	case store.Reserved, store.Applying, store.OutcomeUnknown, store.Applied, store.Reverting, store.Reverted:
	default:
		return executionEvidence{}, errors.New("peer reported an invalid execution stage")
	}
	if reply.Observation != "Unverified" &&
		!(reply.Observation == "Present" && op.Stage == store.Applied) &&
		!(reply.Observation == "FencedAbsent" && op.Stage == store.Reverted) {
		return executionEvidence{}, errors.New("peer reported inconsistent execution evidence")
	}
	if reply.Peer != intent.PeerPlan.Target || reply.Controller != c.client.config.Node ||
		op.Kind != store.CreatePeer || op.OwnerID != plan.OwnerID || op.Generation != plan.Generation ||
		op.ArtifactDigest != plan.ArtifactDigest || !matchingReceipt(plan, op.Receipt) ||
		(intent.Status.Peer != (store.Receipt{}) && op.Receipt != intent.Status.Peer) {
		return executionEvidence{}, errors.New("peer evidence differs from the durable request")
	}
	return reply, nil
}

func matchingReceipt(plan store.Plan, receipt store.Receipt) bool {
	return receipt.RequestID == plan.RequestID && receipt.PlanDigest == plan.Digest() &&
		receipt.Revision != 0 && receipt.Revision-1 == plan.ExpectedRevision && receipt.Fence == receipt.Revision
}
