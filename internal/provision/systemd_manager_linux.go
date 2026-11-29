package provision

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"neo-tunnel/internal/domain"
	"neo-tunnel/internal/durable"
	"neo-tunnel/internal/store"
)

// Systemd provides the opt-in host-local provisioning API. All writers use
// the same store and executor lock, including after the CLI has been killed.
type Systemd struct {
	inventory localInventory
	machineID string
	store     store.Store
}

func OpenSystemd() (Systemd, error) {
	if os.Geteuid() != 0 {
		return Systemd{}, errors.New("local provisioning requires root on the systemd host")
	}
	if err := trustedPath(inventoryFile, false, 0022); err != nil {
		return Systemd{}, err
	}
	inventory, err := DecodeLocalJSON[localInventory](inventoryFile)
	if err != nil {
		return Systemd{}, err
	}
	if inventory.Version != 1 || !domain.ValidResourceName(inventory.ServerID) {
		return Systemd{}, errors.New("invalid local inventory version or server ID")
	}
	for _, claim := range inventory.Protected {
		if claim.Validate() != nil || claim.Listener.Namespace != "host" {
			return Systemd{}, errors.New("invalid protected listener in local inventory")
		}
	}
	raw, err := os.ReadFile("/etc/machine-id")
	if err != nil {
		return Systemd{}, err
	}
	machine := strings.TrimSpace(string(raw))
	if _, err := hex.DecodeString(machine); err != nil || len(machine) != 32 || machine == strings.Repeat("0", 32) {
		return Systemd{}, errors.New("local provisioning requires a persistent systemd machine ID")
	}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		return Systemd{}, fmt.Errorf("local provisioning requires cgroup v2: %w", err)
	}
	self, err := os.Stat("/proc/self/ns/net")
	if err != nil {
		return Systemd{}, err
	}
	init, err := os.Stat("/proc/1/ns/net")
	if err != nil || !os.SameFile(self, init) {
		return Systemd{}, errors.New("manager must share the network namespace of PID 1")
	}
	for _, path := range []string{unitDir, wantsDir} {
		if err := trustedPath(path, true, 0022); err != nil {
			return Systemd{}, err
		}
	}
	if err := trustedPath(localState, true, 0077); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Systemd{}, err
	}
	return Systemd{inventory, machine, store.New(localState, inventory.ServerID)}, nil
}

func (s Systemd) plan(b instanceBundle, revision uint64) store.Plan {
	return store.Plan{RequestID: b.manifest.RequestID, ServerID: s.inventory.ServerID,
		OwnerID: b.manifest.OwnerID, ExpectedRevision: revision, Generation: b.manifest.Generation,
		ArtifactDigest: b.digest, Claims: b.claims, Kind: b.manifest.kind()}
}

func (s Systemd) Plan(ctx context.Context, m Manifest) (store.Plan, error) {
	b, err := s.bundle(m)
	if err != nil {
		return store.Plan{}, err
	}
	snapshot, err := s.store.Read()
	if err != nil {
		return store.Plan{}, err
	}
	plan := s.plan(b, snapshot.Revision)
	if prior, exists := snapshot.Operations[m.RequestID]; exists {
		plan.ExpectedRevision = prior.Receipt.Revision - 1
		if plan.Digest() != prior.Receipt.PlanDigest {
			return store.Plan{}, store.ErrRequestMismatch
		}
	} else if err := s.checkNew(snapshot, plan); err != nil {
		return store.Plan{}, err
	}
	return plan, b.validate(ctx)
}

func (s Systemd) Apply(ctx context.Context, m Manifest, plan store.Plan) (LocalReport, error) {
	if m.kind() != "" {
		return LocalReport{}, errors.New("use the two-host creation workflow for this manifest")
	}
	b, err := s.bundle(m)
	if err != nil {
		return LocalReport{}, err
	}
	if plan.Digest() != s.plan(b, plan.ExpectedRevision).Digest() {
		return LocalReport{}, store.ErrPlanDigest
	}
	unlock, err := s.lock(ctx)
	if err != nil {
		return LocalReport{}, err
	}
	defer unlock()
	receipt, err := s.reserve(ctx, m, plan)
	if err != nil {
		if errors.Is(err, store.ErrUnknownCommit) {
			report, _ := s.InspectRequest(ctx, plan.RequestID)
			report.Result, report.Detail = store.OutcomeUnknown, err.Error()
			return report, err
		}
		return LocalReport{}, err
	}
	return s.resume(ctx, receipt)
}

// reserve runs under the host executor lock.
func (s Systemd) reserve(ctx context.Context, m Manifest, plan store.Plan) (store.Receipt, error) {
	snapshot, err := s.store.Read()
	if err != nil {
		return store.Receipt{}, err
	}
	if existing, ok := snapshot.Operations[plan.RequestID]; ok {
		if existing.Receipt.PlanDigest != plan.Digest() {
			return store.Receipt{}, store.ErrRequestMismatch
		}
		return s.store.Reserve(ctx, plan, plan.Digest())
	}
	b, err := s.bundle(m)
	if err != nil {
		return store.Receipt{}, err
	}
	if plan.Digest() != s.plan(b, plan.ExpectedRevision).Digest() {
		return store.Receipt{}, store.ErrPlanDigest
	}
	if err := s.checkNew(snapshot, plan); err != nil {
		return store.Receipt{}, err
	}
	if err := b.validate(ctx); err != nil {
		return store.Receipt{}, err
	}
	if err := b.persist(); err != nil {
		return store.Receipt{}, err
	}
	return s.store.Reserve(ctx, plan, plan.Digest())
}

func (s Systemd) checkNew(snapshot store.Snapshot, plan store.Plan) error {
	// Check conflicts before staging. Store.Reserve repeats journal checks.
	for _, claim := range plan.Claims {
		for _, protected := range s.inventory.Protected {
			if claim.Listener.Overlaps(protected.Listener) {
				return &store.PortConflict{Listener: claim.Listener, OwnerID: protected.Purpose}
			}
		}
	}
	return store.CheckNewPlan(snapshot, plan)
}

func (s Systemd) Resume(ctx context.Context, request string) (LocalReport, error) {
	unlock, err := s.lock(ctx)
	if err != nil {
		return LocalReport{}, err
	}
	defer unlock()
	snapshot, err := s.store.Read()
	if err != nil {
		return LocalReport{}, err
	}
	operation, ok := snapshot.Operations[request]
	if !ok {
		return LocalReport{}, fmt.Errorf("unknown local request %q", request)
	}
	if operation.Kind != "" {
		return LocalReport{}, errors.New("use the two-host creation workflow for this request")
	}
	return s.resume(ctx, operation.Receipt)
}

func (s Systemd) resume(ctx context.Context, receipt store.Receipt) (LocalReport, error) {
	runErr := (Local{Store: s.store, Adapter: s}).Resume(ctx, receipt)
	inspection, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	report, err := s.InspectRequest(inspection, receipt.RequestID)
	if errors.Is(runErr, store.ErrUnknownCommit) {
		report.Result, report.Detail = store.OutcomeUnknown, runErr.Error()
	}
	if err == nil && report.Result == store.OutcomeUnknown && runErr == nil {
		runErr = ErrUnresolved
	}
	return report, errors.Join(runErr, err)
}

type ListenerReport struct {
	Claim domain.Claim `json:"claim"`
	State string       `json:"state"`
	PID   int          `json:"pid,omitempty"`
}

type UnitReport struct {
	Name        string           `json:"name"`
	LoadState   string           `json:"load_state"`
	ActiveState string           `json:"active_state"`
	Job         string           `json:"job,omitempty"`
	MainPID     int              `json:"main_pid,omitempty"`
	Listeners   []ListenerReport `json:"listeners"`
}

type LocalReport struct {
	RequestID      string       `json:"request_id"`
	OwnerID        string       `json:"owner_id"`
	Generation     uint64       `json:"generation"`
	Fence          uint64       `json:"fence"`
	Stage          store.Stage  `json:"stage"`
	Result         store.Stage  `json:"result"`
	Observation    string       `json:"observation"`
	ArtifactDigest string       `json:"artifact_digest"`
	Reservations   int          `json:"reservations"`
	Units          []UnitReport `json:"units,omitempty"`
	Detail         string       `json:"detail,omitempty"`
}

func (s Systemd) InspectRequest(ctx context.Context, request string) (LocalReport, error) {
	snapshot, err := s.store.Read()
	if err != nil {
		return LocalReport{}, err
	}
	op, ok := snapshot.Operations[request]
	if !ok {
		return LocalReport{}, fmt.Errorf("unknown local request %q", request)
	}
	work := operationWork(snapshot, op)
	report := LocalReport{
		RequestID: request, OwnerID: op.OwnerID, Generation: op.Generation, Fence: op.Receipt.Fence,
		Stage: op.Stage, Result: store.OutcomeUnknown, Observation: "Unverified",
		ArtifactDigest: op.ArtifactDigest, Reservations: len(work.Reservations),
	}
	observation, units, err := s.observe(ctx, work)
	report.Units = units
	switch observation.State {
	case Present:
		report.Observation = "Present"
		if report.Stage == store.Applied {
			report.Result = store.Applied
		}
	case FencedAbsent:
		report.Observation = "FencedAbsent"
		if report.Stage == store.Reverted {
			report.Result = store.Reverted
		}
	}
	if report.Result != store.OutcomeUnknown {
		if err = s.store.ConfirmOperation(ctx, op); err != nil {
			report.Result = store.OutcomeUnknown
		}
	}
	if err != nil {
		report.Detail = err.Error()
	}
	return report, nil
}

func (s Systemd) lock(ctx context.Context) (func(), error) {
	if err := secureMkdir(localState); err != nil {
		return nil, err
	}
	path := filepath.Join(localState, ".systemd-executor.lock")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	unlock := func() { _ = file.Close() }
	if err := trustedPath(path, false, 0077); err != nil {
		unlock()
		return nil, err
	}
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for ctx.Err() == nil {
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return unlock, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			unlock()
			return nil, err
		}
		select {
		case <-ctx.Done():
		case <-tick.C:
		}
	}
	unlock()
	return nil, ctx.Err()
}

func secureMkdir(path string) error {
	if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := trustedPath(path, true, 0077); err != nil {
		return err
	}
	return durable.ConfirmReplacement(filepath.Dir(path))
}

// Reject symlinks and user-writable components in the managed roots and
// binary paths. Root owns both the systemd inventory and the local journal.
func trustedPath(path string, directory bool, denied os.FileMode) error {
	for current := path; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		owner := info.Sys().(*syscall.Stat_t).Uid
		kindOK := info.Mode().IsRegular()
		if directory || current != path {
			kindOK = info.IsDir()
		}
		mask := denied
		if current != path {
			mask = 0022
		}
		if owner != 0 || info.Mode().Perm()&mask != 0 || !kindOK {
			return fmt.Errorf("untrusted local path %s", current)
		}
		if current == "/" {
			return nil
		}
	}
}
