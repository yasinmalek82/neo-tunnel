package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"

	"neo-tunnel/internal/domain"
	"neo-tunnel/internal/durable"
)

const (
	schemaVersion    = 1
	maxSnapshotBytes = 8 << 20
	maxPlanClaims    = 256
)

var (
	ErrInvalidPlan     = errors.New("invalid reservation plan")
	ErrPlanDigest      = errors.New("plan digest does not match preview")
	ErrRequestMismatch = errors.New("request ID is already bound to a different plan")
	ErrStaleRevision   = errors.New("snapshot revision changed after planning")
	ErrOwnerBusy       = errors.New("owner already has an unresolved operation")
	ErrStaleFence      = errors.New("operation fence is stale")
	ErrStaleStage      = errors.New("operation stage changed")
	ErrUnknownCommit   = durable.ErrUnknownCommit
)

type PlanKind string

const (
	CreateIngress PlanKind = "create-ingress"
	CreatePeer    PlanKind = "create-peer"
)

type Stage string

const (
	Reserved       Stage = "Reserved"
	Applying       Stage = "Applying"
	OutcomeUnknown Stage = "OutcomeUnknown"
	Applied        Stage = "Applied"
	Reverting      Stage = "Reverting"
	Reverted       Stage = "Reverted"
)

type Plan struct {
	RequestID        string         `json:"request_id"`
	ServerID         string         `json:"server_id"`
	OwnerID          string         `json:"owner_id"`
	ExpectedRevision uint64         `json:"expected_revision"`
	Generation       uint64         `json:"generation"`
	ArtifactDigest   string         `json:"artifact_digest"`
	Claims           []domain.Claim `json:"claims"`
	Kind             PlanKind       `json:"kind,omitempty"`
}

func (p Plan) Digest() string {
	// Invalid addresses are rejected before any snapshot accepts the plan.
	raw, err := json.Marshal(p)
	if err != nil {
		return ""
	}
	hash := sha256.New()
	_, _ = hash.Write([]byte("neo-tunnel/local-plan/v1\x00"))
	_, _ = hash.Write(raw)
	return hex.EncodeToString(hash.Sum(nil))
}

type Receipt struct {
	RequestID  string `json:"request_id"`
	PlanDigest string `json:"plan_digest"`
	Revision   uint64 `json:"revision"`
	Fence      uint64 `json:"fence"`
}

type Operation struct {
	Receipt        Receipt  `json:"receipt"`
	OwnerID        string   `json:"owner_id"`
	Generation     uint64   `json:"generation"`
	ArtifactDigest string   `json:"artifact_digest"`
	Stage          Stage    `json:"stage"`
	Kind           PlanKind `json:"kind,omitempty"`
}

type Reservation struct {
	OwnerID    string       `json:"owner_id"`
	RequestID  string       `json:"request_id"`
	Generation uint64       `json:"generation"`
	Claim      domain.Claim `json:"claim"`
}

type Snapshot struct {
	SchemaVersion int                  `json:"schema_version"`
	ServerID      string               `json:"server_id"`
	Revision      uint64               `json:"revision"`
	Reservations  []Reservation        `json:"reservations"`
	Operations    map[string]Operation `json:"operations"`
}

type PortConflict struct {
	Listener domain.Listener
	OwnerID  string
}

func (e *PortConflict) Error() string {
	return fmt.Sprintf("%s port %d in %s is reserved by %s", e.Listener.Protocol, e.Listener.Port, e.Listener.Namespace, e.OwnerID)
}

// Store is a host-scoped inventory on a local filesystem. Its lock is held
// only for snapshot comparison and replacement.
type Store struct {
	dir      string
	serverID string
}

func New(dir, serverID string) Store {
	return Store{dir: dir, serverID: serverID}
}

func (s Store) snapshotPath() string {
	return filepath.Join(s.dir, "snapshot.json")
}

func (s Store) Read() (Snapshot, error) {
	if !filepath.IsAbs(s.dir) || !domain.ValidResourceName(s.serverID) {
		return Snapshot{}, errors.New("invalid host store path or server ID")
	}
	file, err := os.Open(s.snapshotPath())
	if os.IsNotExist(err) {
		return Snapshot{
			SchemaVersion: schemaVersion, ServerID: s.serverID,
			Operations: map[string]Operation{}, Reservations: []Reservation{},
		}, nil
	}
	if err != nil {
		return Snapshot{}, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxSnapshotBytes+1))
	if err != nil {
		return Snapshot{}, err
	}
	if len(raw) > maxSnapshotBytes {
		return Snapshot{}, errors.New("host snapshot exceeds size limit")
	}
	var snapshot Snapshot
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&snapshot); err != nil {
		return Snapshot{}, fmt.Errorf("invalid host snapshot: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return Snapshot{}, errors.New("host snapshot must contain exactly one value")
	}
	if snapshot.SchemaVersion != schemaVersion || snapshot.ServerID != s.serverID ||
		snapshot.Revision == 0 || snapshot.Operations == nil || snapshot.Reservations == nil {
		return Snapshot{}, errors.New("snapshot schema or host identity does not match store")
	}
	for id, op := range snapshot.Operations {
		if !domain.ValidResourceName(id) || id != op.Receipt.RequestID || !domain.ValidResourceName(op.OwnerID) ||
			op.Generation == 0 || op.Receipt.Fence == 0 || op.Receipt.Fence != op.Receipt.Revision ||
			op.Receipt.Revision > snapshot.Revision || !validStage(op.Stage) ||
			!validKind(op.Kind) || (op.Stage == Reverting && op.Kind == "") || !validDigest(op.ArtifactDigest) || !validDigest(op.Receipt.PlanDigest) {
			return Snapshot{}, errors.New("invalid operation in host snapshot")
		}
	}
	for _, reservation := range snapshot.Reservations {
		op, found := snapshot.Operations[reservation.RequestID]
		if !found || op.Kind == CreatePeer || op.Stage == Reverted || op.OwnerID != reservation.OwnerID || reservation.Generation != op.Generation ||
			reservation.Claim.Validate() != nil {
			return Snapshot{}, errors.New("reservation has invalid ownership")
		}
	}
	return snapshot, nil
}

// Validate checks plan structure and the caller's expected digest without writing.
func (plan Plan) Validate(expectedDigest string) error {
	if !domain.ValidResourceName(plan.ServerID) || !domain.ValidResourceName(plan.OwnerID) ||
		!domain.ValidResourceName(plan.RequestID) || plan.Generation == 0 ||
		!validDigest(plan.ArtifactDigest) || !validKind(plan.Kind) || len(plan.Claims) > maxPlanClaims ||
		(plan.Kind == CreatePeer) != (len(plan.Claims) == 0) || (plan.Kind != "" && plan.Generation != 1) {
		return ErrInvalidPlan
	}
	digest := plan.Digest()
	if digest == "" || digest != expectedDigest {
		return ErrPlanDigest
	}
	for index, current := range plan.Claims {
		if err := current.Validate(); err != nil {
			return errors.Join(ErrInvalidPlan, err)
		}
		for _, prior := range plan.Claims[:index] {
			if current.Listener.Overlaps(prior.Listener) {
				return fmt.Errorf("%w: overlapping claims", ErrInvalidPlan)
			}
		}
	}
	return nil
}

func (s Store) Reserve(ctx context.Context, plan Plan, expectedDigest string) (Receipt, error) {
	if s.serverID != plan.ServerID {
		return Receipt{}, ErrInvalidPlan
	}
	if err := plan.Validate(expectedDigest); err != nil {
		return Receipt{}, err
	}
	digest := expectedDigest
	unlock, err := s.lock(ctx)
	if err != nil {
		return Receipt{}, err
	}
	defer unlock()
	snapshot, err := s.Read()
	if err != nil {
		return Receipt{}, err
	}
	if existing, found := snapshot.Operations[plan.RequestID]; found {
		if existing.Receipt.PlanDigest != digest {
			return Receipt{}, ErrRequestMismatch
		}
		if err := durable.ConfirmReplacement(s.dir); err != nil {
			return Receipt{}, err
		}
		return existing.Receipt, nil
	}
	if err := CheckNewPlan(snapshot, plan); err != nil {
		return Receipt{}, err
	}
	snapshot.Revision++
	receipt := Receipt{plan.RequestID, digest, snapshot.Revision, snapshot.Revision}
	snapshot.Operations[plan.RequestID] = Operation{receipt, plan.OwnerID, plan.Generation, plan.ArtifactDigest, Reserved, plan.Kind}
	for _, claim := range plan.Claims {
		claim.Listener.Address = claim.Listener.Address.Unmap()
		snapshot.Reservations = append(snapshot.Reservations, Reservation{plan.OwnerID, plan.RequestID, plan.Generation, claim})
	}
	if err := s.write(snapshot); err != nil {
		return Receipt{}, err
	}
	return receipt, nil
}

// CheckNewPlan previews the journal constraints for a new, structurally
// valid plan. Reserve repeats them against the locked snapshot.
func CheckNewPlan(snapshot Snapshot, plan Plan) error {
	if snapshot.Revision != plan.ExpectedRevision {
		return ErrStaleRevision
	}
	for _, existing := range snapshot.Operations {
		if existing.OwnerID == plan.OwnerID {
			if existing.Stage != Applied && existing.Stage != Reverted {
				return ErrOwnerBusy
			}
			if plan.Generation <= existing.Generation {
				return ErrStaleFence
			}
		}
	}
	for _, requested := range plan.Claims {
		for _, current := range snapshot.Reservations {
			if requested.Listener.Overlaps(current.Claim.Listener) {
				return &PortConflict{requested.Listener, current.OwnerID}
			}
		}
	}
	if snapshot.Revision == math.MaxUint64 {
		return errors.New("snapshot revision exhausted")
	}
	return nil
}

// ConfirmOperation makes a previously observed replacement durable before
// an executor relies on it. An ambiguous fsync is never authority to act.
func (s Store) ConfirmOperation(ctx context.Context, operation Operation) error {
	unlock, err := s.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	snapshot, err := s.Read()
	if err != nil {
		return err
	}
	current, found := snapshot.Operations[operation.Receipt.RequestID]
	if !found || current.Receipt != operation.Receipt {
		return ErrStaleFence
	}
	if current != operation {
		return ErrStaleStage
	}
	return durable.ConfirmReplacement(s.dir)
}

// Advance records a step intent or its outcome. An unknown outcome retains
// every reservation until the caller can inspect the local runtime.
func (s Store) Advance(ctx context.Context, receipt Receipt, from, to Stage) error {
	if !validTransition(from, to) {
		return errors.New("invalid operation transition")
	}
	unlock, err := s.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	snapshot, err := s.Read()
	if err != nil {
		return err
	}
	op, found := snapshot.Operations[receipt.RequestID]
	if !found || op.Receipt != receipt || (to == Reverting && op.Kind == "") {
		return ErrStaleFence
	}
	if op.Stage == to {
		if to == Applying {
			return ErrStaleStage
		}
		return durable.ConfirmReplacement(s.dir)
	}
	if op.Stage != from {
		return ErrStaleStage
	}
	if snapshot.Revision == math.MaxUint64 {
		return errors.New("snapshot revision exhausted")
	}
	op.Stage = to
	snapshot.Operations[receipt.RequestID] = op
	if to == Reverted {
		snapshot.Reservations = slices.DeleteFunc(snapshot.Reservations, func(reservation Reservation) bool {
			return reservation.RequestID == receipt.RequestID
		})
	}
	snapshot.Revision++
	return s.write(snapshot)
}

func validKind(kind PlanKind) bool {
	return kind == "" || kind == CreatePeer || kind == CreateIngress
}

func validStage(stage Stage) bool {
	switch stage {
	case Reserved, Applying, OutcomeUnknown, Applied, Reverting, Reverted:
		return true
	default:
		return false
	}
}

func validDigest(digest string) bool {
	if len(digest) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}

func validTransition(from, to Stage) bool {
	switch from {
	case Reserved:
		return to == Applying || to == Reverting
	case Applying:
		return to == Applied || to == OutcomeUnknown || to == Reverted || to == Reverting
	case OutcomeUnknown:
		return to == Applied || to == Reverted || to == Reverting
	case Applied:
		return to == Reverting
	case Reverting:
		return to == Reverted
	default:
		return false
	}
}

func (s Store) write(snapshot Snapshot) error {
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	if len(raw)+1 > maxSnapshotBytes {
		return errors.New("host snapshot exceeds size limit")
	}
	return durable.AtomicWrite(s.snapshotPath(), append(raw, '\n'), 0600)
}

func (s Store) lock(ctx context.Context) (func(), error) {
	if !filepath.IsAbs(s.dir) || !domain.ValidResourceName(s.serverID) {
		return nil, errors.New("invalid host store path or server ID")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(s.dir, 0700); err != nil {
		return nil, err
	}
	return durable.Lock(ctx, filepath.Join(s.dir, ".snapshot.lock"))
}
