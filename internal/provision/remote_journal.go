package provision

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"neo-tunnel/internal/domain"
	"neo-tunnel/internal/durable"
	"neo-tunnel/internal/store"
)

type RemoteOutcome string

const (
	RemoteUnknown  RemoteOutcome = "Unknown"
	RemotePrepared RemoteOutcome = "Prepared"
)

type RemoteIntent struct {
	Version    int                  `json:"version"`
	Controller RemoteTrust          `json:"controller"`
	Peer       RemoteTrust          `json:"peer"`
	Request    PrepareRequest       `json:"request"`
	Outcome    RemoteOutcome        `json:"outcome"`
	Prepared   *PreparedReservation `json:"prepared,omitempty"`
}

// Prepare records the immutable request before sending it. Its journal
// transaction ends before entering the transport.
func (c *RemoteClient) Prepare(ctx context.Context, plan store.Plan, digest string) (RemoteIntent, error) {
	if plan.ServerID != c.config.Peer.Node.ServerID {
		return RemoteIntent{}, errors.New("plan targets a different peer")
	}
	if plan.Kind != "" {
		return RemoteIntent{}, errors.New("use tunnel-create for a two-host plan")
	}
	if err := plan.Validate(digest); err != nil {
		return RemoteIntent{}, err
	}
	intent, err := c.record(ctx, plan.RequestID, PrepareRequest{c.config.Peer.Node, plan, digest}, nil)
	if err != nil || intent.Prepared != nil {
		return intent, err
	}
	result, err := c.exchange(ctx, RemotePrepare, intent.Request)
	return c.settle(ctx, intent, result, err)
}

// Resume reads the original request from disk and inspects the pinned peer.
// A missing request is not proof of absence: an earlier Prepare may arrive
// later. The only allowed retry submits exactly the persisted request.
func (c *RemoteClient) Resume(ctx context.Context, requestID string) (RemoteIntent, error) {
	intent, err := c.Status(ctx, requestID)
	if err != nil || intent.Prepared != nil {
		return intent, err
	}
	result, err := c.exchange(ctx, RemoteInspect, intent.Request)
	var remote *RemoteError
	if errors.As(err, &remote) && remote.Code == "request_not_found" {
		result, err = c.exchange(ctx, RemotePrepare, intent.Request)
	}
	return c.settle(ctx, intent, result, err)
}

func (c *RemoteClient) settle(ctx context.Context, intent RemoteIntent, result PreparedReservation, rpcErr error) (RemoteIntent, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if rpcErr == nil {
		committed, err := c.record(ctx, intent.Request.Plan.RequestID, intent.Request, &result)
		if err != nil {
			return intent, err
		}
		return committed, nil
	}
	// Another process may have received the same receipt while this RPC failed.
	current, err := c.Status(ctx, intent.Request.Plan.RequestID)
	if err == nil && current.Prepared != nil {
		return current, nil
	}
	return intent, errors.Join(rpcErr, err)
}

func (c *RemoteClient) Status(ctx context.Context, requestID string) (RemoteIntent, error) {
	return c.record(ctx, requestID, PrepareRequest{}, nil)
}

// record serializes read/compare/write only. A concurrent failure cannot
// replace a committed receipt, and a reused ID cannot change a recorded plan.
func (c *RemoteClient) record(ctx context.Context, id string, request PrepareRequest, result *PreparedReservation) (RemoteIntent, error) {
	if !domain.ValidResourceName(id) {
		return RemoteIntent{}, errors.New("invalid remote request ID")
	}
	dir := c.config.StateDir
	newIntent := request.Plan.RequestID != ""
	if newIntent {
		if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return RemoteIntent{}, err
		}
		if err := durable.ConfirmReplacement(filepath.Dir(dir)); err != nil {
			return RemoteIntent{}, err
		}
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return RemoteIntent{}, err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return RemoteIntent{}, errors.New("controller journal requires a private state directory")
	}
	unlock, err := durable.Lock(ctx, filepath.Join(dir, ".remote.lock"))
	if err != nil {
		return RemoteIntent{}, err
	}
	defer unlock()
	path := filepath.Join(dir, id+".json")
	var intent RemoteIntent
	err = readRemoteFile(path, &intent)
	if errors.Is(err, os.ErrNotExist) && newIntent && result == nil {
		intent = RemoteIntent{remoteVersion, c.identity, c.config.Peer, request, RemoteUnknown, nil}
		return intent, writeRemoteFile(path, intent)
	}
	if err != nil {
		return RemoteIntent{}, err
	}
	if err := c.checkIntent(id, intent); err != nil {
		return RemoteIntent{}, err
	}
	if newIntent && request.PlanDigest != intent.Request.PlanDigest {
		return RemoteIntent{}, store.ErrRequestMismatch
	}
	if result != nil && intent.Prepared == nil {
		intent.Outcome, intent.Prepared = RemotePrepared, result
		return intent, writeRemoteFile(path, intent)
	}
	if result != nil && result.Operation != intent.Prepared.Operation {
		return RemoteIntent{}, errors.New("remote receipt changed for a prepared request")
	}
	if err := durable.ConfirmReplacement(dir); err != nil {
		intent.Outcome, intent.Prepared = RemoteUnknown, nil
		return intent, err
	}
	return intent, nil
}

func (c *RemoteClient) checkIntent(id string, intent RemoteIntent) error {
	if intent.Version != remoteVersion || intent.Controller != c.identity || intent.Peer != c.config.Peer ||
		intent.Request.Target != c.config.Peer.Node || intent.Request.Plan.RequestID != id ||
		intent.Request.Plan.ServerID != intent.Peer.Node.ServerID {
		return errors.New("remote intent belongs to a different request or identity")
	}
	if err := intent.Request.Plan.Validate(intent.Request.PlanDigest); err != nil {
		return fmt.Errorf("invalid recorded remote intent: %w", err)
	}
	switch {
	case intent.Outcome == RemoteUnknown && intent.Prepared == nil:
		return nil
	case intent.Outcome == RemotePrepared && intent.Prepared != nil && c.matches(intent.Request, *intent.Prepared):
		return nil
	default:
		return errors.New("invalid remote intent outcome")
	}
}
