package provision

import (
	"context"
	"errors"
	"time"

	"neo-tunnel/internal/store"
)

var ErrUnresolved = errors.New("local outcome must be reconciled")

type Work struct {
	Operation    store.Operation
	Reservations []store.Reservation
}

type ObservationState uint8

const (
	Unverified ObservationState = iota
	Present
	// FencedAbsent is proof that this generation has no resources and an
	// earlier executor can no longer start it.
	FencedAbsent
)

type Observation struct {
	State      ObservationState
	Fence      uint64
	Generation uint64
	Digest     string
}

type Adapter interface {
	Activate(context.Context, Work) error
	Inspect(context.Context, Work) (Observation, error)
}

// A continuing adapter can safely repeat the same generation under an
// executor lock, even if an earlier start is already queued.
type continuingAdapter interface {
	Continue(context.Context, Work) error
}

type Local struct {
	Store   store.Store
	Adapter Adapter
}

// Resume records the intent before visiting the adapter. An existing
// in-flight operation is always inspected before any further effects.
func (r Local) Resume(ctx context.Context, receipt store.Receipt) error {
	if r.Adapter == nil {
		return errors.New("local provisioner requires an adapter")
	}
	snapshot, err := r.Store.Read()
	if err != nil {
		return err
	}
	operation, found := snapshot.Operations[receipt.RequestID]
	if !found || operation.Receipt != receipt {
		return store.ErrStaleFence
	}
	if operation.Stage != store.Reserved {
		if err := r.Store.ConfirmOperation(ctx, operation); err != nil {
			return err
		}
	}
	if operation.Stage == store.Reverting {
		return store.ErrStaleStage
	}
	if operation.Stage == store.Applied || operation.Stage == store.Reverted {
		return nil
	}
	work := operationWork(snapshot, operation)
	var activationError error
	if operation.Stage == store.Reserved {
		if err := r.Store.Advance(ctx, receipt, store.Reserved, store.Applying); err != nil {
			return err
		}
		work.Operation.Stage = store.Applying
		activationError = r.Adapter.Activate(ctx, work)
	}
	observation, inspectionError := r.Adapter.Inspect(ctx, work)
	if adapter, ok := r.Adapter.(continuingAdapter); ok && operation.Stage != store.Reserved &&
		inspectionError == nil && observation.State == Unverified {
		activationError = adapter.Continue(ctx, work)
		observation, inspectionError = r.Adapter.Inspect(ctx, work)
	}
	durableCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	stage := work.Operation.Stage
	if inspectionError == nil && observation.Fence == receipt.Fence {
		if observation.State == Present && observation.Generation == operation.Generation &&
			observation.Digest == operation.ArtifactDigest {
			return r.Store.Advance(durableCtx, receipt, stage, store.Applied)
		}
		if observation.State == FencedAbsent {
			return r.Store.Advance(durableCtx, receipt, stage, store.Reverted)
		}
	}
	if stage == store.Applying {
		err = r.Store.Advance(durableCtx, receipt, stage, store.OutcomeUnknown)
	}
	return errors.Join(ErrUnresolved, activationError, inspectionError, err)
}

func operationWork(snapshot store.Snapshot, operation store.Operation) Work {
	work := Work{Operation: operation}
	for _, resource := range snapshot.Reservations {
		if resource.RequestID == operation.Receipt.RequestID {
			work.Reservations = append(work.Reservations, resource)
		}
	}
	return work
}
