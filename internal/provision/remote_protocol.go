package provision

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"strings"

	"neo-tunnel/internal/domain"
	"neo-tunnel/internal/store"
)

const (
	RemotePrefix  = "/v2/provision/"
	remoteVersion = 2
	maxRemoteJSON = 128 << 10
)

type RemoteNode struct {
	ServerID    string `json:"server_id"`
	Incarnation string `json:"incarnation"`
}

func (n RemoteNode) valid() bool {
	return domain.ValidResourceName(n.ServerID) && domain.ValidResourceName(n.Incarnation)
}

// RemoteTrust maps the fingerprint of a verified TLS leaf to one installation.
type RemoteTrust struct {
	Node        RemoteNode `json:"node"`
	Certificate string     `json:"certificate_sha256"`
}

func (t RemoteTrust) valid() bool {
	return t.Node.valid() && validRemoteDigest(t.Certificate)
}

func (t RemoteTrust) matches(connection *tls.ConnectionState) bool {
	if connection == nil || len(connection.VerifiedChains) == 0 || len(connection.VerifiedChains[0]) == 0 {
		return false
	}
	return t.Certificate == certificateDigest(connection.VerifiedChains[0][0].Raw)
}

func certificateDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func validRemoteDigest(digest string) bool {
	_, err := hex.DecodeString(digest)
	return len(digest) == sha256.Size*2 && err == nil && digest == strings.ToLower(digest)
}

type RemoteAction string

const (
	RemoteCapabilities RemoteAction = "capabilities"
	RemotePrepare      RemoteAction = "prepare"
	RemoteInspect      RemoteAction = "inspect"
	RemoteActivate     RemoteAction = "activate"
	RemoteAbort        RemoteAction = "abort"
)

type RemoteAgentConfig struct {
	Node       RemoteNode     `json:"node"`
	Controller RemoteTrust    `json:"controller"`
	Allow      []RemoteAction `json:"allow"`
	Execute    bool           `json:"execute,omitempty"`
}

type Capabilities struct {
	Version    int            `json:"version"`
	Peer       RemoteNode     `json:"peer"`
	Controller RemoteNode     `json:"controller"`
	Operations []RemoteAction `json:"operations"`
	Revision   uint64         `json:"revision"`
}

type PrepareRequest struct {
	Target     RemoteNode `json:"target"`
	Plan       store.Plan `json:"plan"`
	PlanDigest string     `json:"plan_digest"`
}

type InspectRequest struct {
	Target     RemoteNode `json:"target"`
	RequestID  string     `json:"request_id"`
	PlanDigest string     `json:"plan_digest"`
}

type PreparedReservation struct {
	Peer       RemoteNode      `json:"peer"`
	Controller RemoteNode      `json:"controller"`
	Operation  store.Operation `json:"operation"`
	Claims     []domain.Claim  `json:"claims"`
}

// PeerPlan is exported by the peer from an operator-installed manifest.
type PeerPlan struct {
	Target    RemoteNode     `json:"target"`
	Plan      store.Plan     `json:"plan"`
	Carrier   netip.AddrPort `json:"carrier"`
	ProxyPort uint16         `json:"proxy_port"`
}

type executionRequest struct {
	Target  RemoteNode    `json:"target"`
	Receipt store.Receipt `json:"receipt"`
}

type executionEvidence struct {
	Peer        RemoteNode      `json:"peer"`
	Controller  RemoteNode      `json:"controller"`
	Operation   store.Operation `json:"operation"`
	Observation string          `json:"observation"`
}

type RemoteError struct {
	Code string `json:"code"`
}

func (e *RemoteError) Error() string { return "remote provisioning: " + e.Code }

func validActions(actions []RemoteAction) bool {
	seen := make(map[RemoteAction]bool, 3)
	for _, action := range actions {
		switch action {
		case RemoteCapabilities, RemotePrepare, RemoteInspect, RemoteActivate, RemoteAbort:
			if seen[action] {
				return false
			}
			seen[action] = true
		default:
			return false
		}
	}
	return seen[RemoteCapabilities]
}

func decodeRemoteJSON(r io.Reader, value any, limit int64) error {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > limit {
		return errors.New("remote JSON exceeds size limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("remote JSON must contain exactly one value")
	}
	return nil
}
