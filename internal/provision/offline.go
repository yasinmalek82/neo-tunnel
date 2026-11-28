package provision

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"neo-tunnel/internal/domain"
	"neo-tunnel/internal/store"
)

const offlineManifestVersion = 1

var (
	ErrOfflineSignature = errors.New("offline plan signature is invalid")
	ErrOfflineTarget    = errors.New("offline plan targets a different host incarnation")
	ErrOfflineExpiry    = errors.New("offline plan is outside its validity period")
)

type OfflineManifest struct {
	Version     int        `json:"version"`
	ServerID    string     `json:"target_server_id"`
	Incarnation string     `json:"target_incarnation"`
	IssuedAt    time.Time  `json:"issued_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	Plan        store.Plan `json:"plan"`
}

type SignedOfflinePlan struct {
	Manifest  OfflineManifest `json:"manifest"`
	Signature []byte          `json:"signature"`
}

func offlinePayload(manifest OfflineManifest) ([]byte, error) {
	raw, err := json.Marshal(manifest)
	if err != nil {
		return nil, err
	}
	return append([]byte("neo-tunnel/offline-operation/v1\x00"), raw...), nil
}

func SignOffline(manifest OfflineManifest, operationKey ed25519.PrivateKey) (SignedOfflinePlan, error) {
	if len(operationKey) != ed25519.PrivateKeySize {
		return SignedOfflinePlan{}, errors.New("invalid operation signing key")
	}
	raw, err := offlinePayload(manifest)
	if err != nil {
		return SignedOfflinePlan{}, err
	}
	return SignedOfflinePlan{Manifest: manifest, Signature: ed25519.Sign(operationKey, raw)}, nil
}

// AcceptOffline confirms the signature against the host's operation trust
// key, then records the same reservation used by online provisioning.
func AcceptOffline(ctx context.Context, s store.Store, serverID, incarnation string, operationKey ed25519.PublicKey, bundle SignedOfflinePlan) (store.Receipt, error) {
	return acceptOffline(ctx, s, serverID, incarnation, operationKey, bundle, time.Now())
}

func acceptOffline(ctx context.Context, s store.Store, serverID, incarnation string, operationKey ed25519.PublicKey, bundle SignedOfflinePlan, now time.Time) (store.Receipt, error) {
	manifest := bundle.Manifest
	manifest.Plan.Claims = slices.Clone(manifest.Plan.Claims)
	if manifest.Version != offlineManifestVersion {
		return store.Receipt{}, errors.New("unsupported offline plan version")
	}
	raw, err := offlinePayload(manifest)
	if err != nil {
		return store.Receipt{}, err
	}
	if len(operationKey) != ed25519.PublicKeySize || !ed25519.Verify(operationKey, raw, bundle.Signature) {
		return store.Receipt{}, ErrOfflineSignature
	}
	if !domain.ValidResourceName(serverID) || !domain.ValidResourceName(incarnation) ||
		manifest.ServerID != serverID || manifest.Plan.ServerID != serverID || manifest.Incarnation != incarnation {
		return store.Receipt{}, ErrOfflineTarget
	}
	if manifest.IssuedAt.IsZero() || manifest.IssuedAt.After(now) || !now.Before(manifest.ExpiresAt) {
		return store.Receipt{}, ErrOfflineExpiry
	}
	return s.Reserve(ctx, manifest.Plan, manifest.Plan.Digest())
}
