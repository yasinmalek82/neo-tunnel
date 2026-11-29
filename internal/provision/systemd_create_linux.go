package provision

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"neo-tunnel/internal/durable"
	"neo-tunnel/internal/store"
)

func (s Systemd) createOperation(ctx context.Context, receipt store.Receipt, kind store.PlanKind) (store.Snapshot, store.Operation, error) {
	snapshot, err := s.store.Read()
	if err != nil {
		return snapshot, store.Operation{}, err
	}
	op, found := snapshot.Operations[receipt.RequestID]
	if !found || op.Receipt != receipt || op.Kind != kind {
		return snapshot, op, store.ErrStaleFence
	}
	return snapshot, op, s.store.ConfirmOperation(ctx, op)
}

// abortCreate releases claims only after the original units cannot be started
// by a queued job or during boot. It runs under the host executor lock.
func (s Systemd) abortCreate(ctx context.Context, receipt store.Receipt, kind store.PlanKind) error {
	snapshot, op, err := s.createOperation(ctx, receipt, kind)
	if err != nil {
		return err
	}
	if op.Stage == store.Reverted {
		return nil
	}
	if op.Stage != store.Reverting {
		if err := s.store.Advance(ctx, receipt, op.Stage, store.Reverting); err != nil {
			return err
		}
		op.Stage = store.Reverting
	}
	work := operationWork(snapshot, op)
	b, err := s.loadBundle(work)
	if err != nil {
		return err
	}
	for _, engine := range b.engines {
		if err := fenceUnit(b.path, engine.unit); err != nil {
			return err
		}
	}
	if _, err := systemctl(ctx, "daemon-reload"); err != nil {
		return err
	}
	for _, engine := range b.engines {
		if _, err := systemctl(ctx, "stop", "--job-mode=replace", engine.unit); err != nil {
			return err
		}
	}
	observation, err := s.Inspect(ctx, work)
	if err != nil || observation.State != FencedAbsent || observation.Fence != receipt.Fence {
		return errors.Join(ErrUnresolved, err)
	}
	return s.store.Advance(ctx, receipt, store.Reverting, store.Reverted)
}

func fenceUnit(bundle, unit string) error {
	fragment := filepath.Join(unitDir, unit)
	boot := filepath.Join(wantsDir, unit)
	current, err := readLink(fragment)
	if err != nil {
		return err
	}
	switch current {
	case "":
		if err := ensureLink("/dev/null", fragment); err != nil {
			return err
		}
	case filepath.Join(bundle, unit):
		// Use a private sibling directory so replacing the known fragment is
		// atomic and retries never reuse an untrusted staging path.
		tmp, err := os.MkdirTemp(unitDir, ".neo-fence-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		link := filepath.Join(tmp, "mask")
		if err := os.Symlink("/dev/null", link); err != nil {
			return err
		}
		if err := os.Rename(link, fragment); err != nil {
			return err
		}
	case "/dev/null":
	default:
		return fmt.Errorf("refusing to mask a different fragment for %s", unit)
	}
	if err := durable.ConfirmReplacement(unitDir); err != nil {
		return err
	}
	target, err := readLink(boot)
	if err != nil {
		return err
	}
	switch target {
	case "":
	case fragment:
		if err := os.Remove(boot); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	default:
		return fmt.Errorf("refusing to remove a different boot link for %s", unit)
	}
	return durable.ConfirmReplacement(wantsDir)
}

func createExecutionContext(ctx context.Context) (context.Context, context.CancelFunc) {
	// Once an authenticated request enters the executor, the HTTP timeout
	// is not evidence that no job ran. Bound execution independently.
	return context.WithTimeout(context.WithoutCancel(ctx), 40*time.Second)
}

func (s Systemd) verifyIngress(ctx context.Context, receipt store.Receipt) error {
	unlock, err := s.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	snapshot, op, err := s.createOperation(ctx, receipt, store.CreateIngress)
	if err != nil {
		return err
	}
	b, err := s.loadBundle(operationWork(snapshot, op))
	if err != nil {
		return err
	}
	return s.checkCreateListeners(ctx, b)
}

func (s Systemd) checkCreateListeners(ctx context.Context, b instanceBundle) error {
	for _, claim := range b.claims {
		for _, protected := range s.inventory.Protected {
			if claim.Listener.Overlaps(protected.Listener) {
				return &store.PortConflict{Listener: claim.Listener, OwnerID: protected.Purpose}
			}
		}
	}
	samples, err := sampleEngines(ctx, b)
	if err != nil {
		return err
	}
	for _, sample := range samples {
		for _, listener := range sample.report.Listeners {
			if listener.State == "other_or_unverified" {
				return &store.PortConflict{Listener: listener.Claim.Listener, OwnerID: "runtime"}
			}
		}
	}
	return nil
}
