package provision

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"time"

	"neo-tunnel/internal/domain"
	"neo-tunnel/internal/store"
)

type RemoteClientConfig struct {
	Node     RemoteNode  `json:"node"`
	Peer     RemoteTrust `json:"peer"`
	Endpoint string      `json:"endpoint"`
	StateDir string      `json:"state_dir"`
}

type RemoteClient struct {
	config   RemoteClientConfig
	identity RemoteTrust
	url      url.URL
	client   *http.Client
}

// OpenRemoteClient layers an exact leaf pin on normal CA, hostname, and
// validity checks. It never follows a redirect or uses a proxy.
func OpenRemoteClient(config RemoteClientConfig, identity *tls.Config) (*RemoteClient, error) {
	endpoint, err := url.Parse(config.Endpoint)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" ||
		endpoint.User != nil || endpoint.Fragment != "" || endpoint.RawQuery != "" || endpoint.ForceQuery ||
		(endpoint.Path != "" && endpoint.Path != "/") || endpoint.RawPath != "" ||
		!filepath.IsAbs(config.StateDir) || filepath.Clean(config.StateDir) != config.StateDir ||
		!config.Node.valid() || !config.Peer.valid() || config.Node.ServerID == config.Peer.Node.ServerID {
		return nil, errors.New("invalid remote provisioning controller configuration")
	}
	if identity == nil || identity.InsecureSkipVerify || identity.RootCAs == nil ||
		len(identity.Certificates) != 1 || len(identity.Certificates[0].Certificate) == 0 || identity.VerifyConnection != nil || identity.VerifyPeerCertificate != nil {
		return nil, errors.New("remote provisioning requires explicit mTLS trust")
	}
	clientTLS := identity.Clone()
	clientTLS.MinVersion = tls.VersionTLS13
	clientTLS.ServerName = endpoint.Hostname()
	clientTLS.VerifyConnection = func(state tls.ConnectionState) error {
		if !config.Peer.matches(&state) {
			return errors.New("remote peer certificate pin mismatch")
		}
		return nil
	}
	return &RemoteClient{
		config: config, url: *endpoint,
		identity: RemoteTrust{config.Node, certificateDigest(identity.Certificates[0].Certificate[0])},
		client: &http.Client{
			Transport:     &http.Transport{TLSClientConfig: clientTLS},
			Timeout:       3 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (c *RemoteClient) Capabilities(ctx context.Context) (Capabilities, error) {
	var result Capabilities
	if err := c.call(ctx, RemoteCapabilities, nil, &result); err != nil {
		return result, err
	}
	if result.Version != remoteVersion || result.Peer != c.config.Peer.Node || result.Controller != c.config.Node ||
		!validActions(result.Operations) {
		return Capabilities{}, errors.New("unexpected remote capability identity or version")
	}
	return result, nil
}

func (c *RemoteClient) exchange(ctx context.Context, action RemoteAction, request PrepareRequest) (PreparedReservation, error) {
	var body any = request
	if action == RemoteInspect {
		body = InspectRequest{request.Target, request.Plan.RequestID, request.PlanDigest}
	}
	var result PreparedReservation
	if err := c.call(ctx, action, body, &result); err != nil {
		return PreparedReservation{}, err
	}
	if !c.matches(request, result) {
		return PreparedReservation{}, errors.New("remote receipt does not match the recorded intent")
	}
	return result, nil
}

func (c *RemoteClient) matches(request PrepareRequest, result PreparedReservation) bool {
	op := result.Operation
	return result.Peer == c.config.Peer.Node && result.Controller == c.config.Node &&
		op.Stage == store.Reserved && op.Kind == request.Plan.Kind && op.OwnerID == request.Plan.OwnerID &&
		op.Generation == request.Plan.Generation && op.ArtifactDigest == request.Plan.ArtifactDigest &&
		op.Receipt.RequestID == request.Plan.RequestID && op.Receipt.PlanDigest == request.PlanDigest &&
		op.Receipt.Revision != 0 && op.Receipt.Revision-1 == request.Plan.ExpectedRevision &&
		op.Receipt.Fence == op.Receipt.Revision && slices.EqualFunc(result.Claims, request.Plan.Claims, equalRemoteClaim)
}

func equalRemoteClaim(actual, expected domain.Claim) bool {
	expected.Listener.Address = expected.Listener.Address.Unmap()
	return actual == expected
}

func (c *RemoteClient) call(ctx context.Context, action RemoteAction, input, output any) error {
	method := http.MethodGet
	var data []byte
	if input != nil {
		method = http.MethodPost
		var err error
		data, err = json.Marshal(input)
		if err != nil {
			return err
		}
	}
	endpoint := c.url
	endpoint.Path = RemotePrefix + string(action)
	req, err := http.NewRequestWithContext(ctx, method, endpoint.String(), bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var result RemoteError
		if err := decodeRemoteJSON(resp.Body, &result, maxRemoteJSON); err == nil && knownRemoteError(resp.StatusCode, result.Code) {
			return &result
		}
		return fmt.Errorf("unexpected remote HTTP status %d", resp.StatusCode)
	}
	return decodeRemoteJSON(resp.Body, output, maxRemoteJSON)
}

func knownRemoteError(status int, code string) bool {
	switch status {
	case http.StatusNotFound:
		return code == "request_not_found"
	case http.StatusForbidden:
		return code == "forbidden"
	case http.StatusBadRequest:
		return slices.Contains([]string{"invalid_request", "invalid_plan", "plan_digest_mismatch"}, code)
	case http.StatusConflict:
		return slices.Contains([]string{"wrong_target", "request_mismatch", "stale_revision", "stale_generation",
			"owner_busy", "port_conflict", "unexpected_stage"}, code)
	case http.StatusServiceUnavailable:
		return code == "outcome_unknown"
	default:
		return false
	}
}
