package provision

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"neo-tunnel/internal/domain"
	"neo-tunnel/internal/durable"
	"neo-tunnel/internal/store"
)

type remoteBinding struct {
	Controller RemoteNode `json:"controller"`
	Peer       RemoteNode `json:"peer"`
}

type remoteServer struct {
	config   RemoteAgentConfig
	store    store.Store
	executor *http.Client
}

// OpenRemoteAgent binds a dedicated Store to one peer and one authorized
// controller. Changing an incarnation requires an explicit migration of state.
func OpenRemoteAgent(ctx context.Context, config RemoteAgentConfig, agentState string) (http.Handler, error) {
	if !config.Node.valid() || !config.Controller.valid() ||
		config.Controller.Node.ServerID == config.Node.ServerID || !validActions(config.Allow) || !filepath.IsAbs(agentState) {
		return nil, errors.New("invalid remote provisioning agent configuration")
	}
	if err := durable.ConfirmReplacement(filepath.Dir(filepath.Clean(agentState))); err != nil {
		return nil, err
	}
	dir := filepath.Join(agentState, "remote-provision")
	if config.Execute {
		return openExecutionAgent(config, dir)
	}
	if slices.Contains(config.Allow, RemoteActivate) || slices.Contains(config.Allow, RemoteAbort) {
		return nil, errors.New("systemd execution is required for activate or abort")
	}
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("peer reservation store requires a private state directory")
	}
	if err := durable.ConfirmReplacement(agentState); err != nil {
		return nil, err
	}
	unlock, err := durable.Lock(ctx, filepath.Join(dir, ".binding.lock"))
	if err != nil {
		return nil, err
	}
	defer unlock()

	s := store.New(dir, config.Node.ServerID)
	expected := remoteBinding{Controller: config.Controller.Node, Peer: config.Node}
	path := filepath.Join(dir, "binding.json")
	var actual remoteBinding
	err = readRemoteFile(path, &actual)
	if errors.Is(err, os.ErrNotExist) {
		snapshot, err := s.Read()
		if err != nil {
			return nil, err
		}
		if snapshot.Revision != 0 {
			return nil, errors.New("remote reservation state is missing its identity binding")
		}
		if err := writeRemoteFile(path, expected); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else if actual != expected {
		return nil, errors.New("remote reservation state belongs to another installation")
	}
	if err := durable.ConfirmReplacement(dir); err != nil {
		return nil, err
	}
	if _, err := s.Read(); err != nil {
		return nil, err
	}
	config.Allow = slices.Clone(config.Allow)
	return remoteServer{config: config, store: s}, nil
}

func (s remoteServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	action := RemoteAction(strings.TrimPrefix(r.URL.Path, RemotePrefix))
	var method string
	switch action {
	case RemoteCapabilities:
		method = http.MethodGet
	case RemotePrepare, RemoteInspect, RemoteActivate, RemoteAbort:
		method = http.MethodPost
	default:
		writeRemoteReply(w, http.StatusNotFound, &RemoteError{"unknown_operation"})
		return
	}
	if !s.config.Controller.matches(r.TLS) || !slices.Contains(s.config.Allow, action) {
		writeRemoteReply(w, http.StatusForbidden, &RemoteError{"forbidden"})
		return
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		writeRemoteReply(w, http.StatusMethodNotAllowed, &RemoteError{"wrong_method"})
		return
	}
	if s.executor != nil {
		s.forwardExecution(w, r)
		return
	}
	switch action {
	case RemoteCapabilities:
		snapshot, err := s.store.Read()
		if err != nil {
			writeRemoteFailure(w, err)
			return
		}
		writeRemoteReply(w, http.StatusOK, Capabilities{
			Version: remoteVersion, Peer: s.config.Node, Controller: s.config.Controller.Node,
			Operations: s.config.Allow, Revision: snapshot.Revision,
		})
	case RemotePrepare:
		s.prepare(w, r)
	case RemoteInspect:
		var request InspectRequest
		if err := decodeRemoteJSON(r.Body, &request, maxRemoteJSON); err != nil ||
			!domain.ValidResourceName(request.RequestID) || !validRemoteDigest(request.PlanDigest) {
			writeRemoteReply(w, http.StatusBadRequest, &RemoteError{"invalid_request"})
			return
		}
		if request.Target != s.config.Node {
			writeRemoteReply(w, http.StatusConflict, &RemoteError{"wrong_target"})
			return
		}
		s.inspect(w, r.Context(), request.RequestID, request.PlanDigest)
	}
}

func (s remoteServer) prepare(w http.ResponseWriter, r *http.Request) {
	var request PrepareRequest
	if err := decodeRemoteJSON(r.Body, &request, maxRemoteJSON); err != nil {
		writeRemoteReply(w, http.StatusBadRequest, &RemoteError{"invalid_request"})
		return
	}
	if request.Target != s.config.Node || request.Plan.ServerID != s.config.Node.ServerID {
		writeRemoteReply(w, http.StatusConflict, &RemoteError{"wrong_target"})
		return
	}
	if request.Plan.Kind != "" {
		writeRemoteFailure(w, store.ErrInvalidPlan)
		return
	}
	receipt, err := s.store.Reserve(r.Context(), request.Plan, request.PlanDigest)
	if err != nil {
		writeRemoteFailure(w, err)
		return
	}
	s.inspect(w, r.Context(), receipt.RequestID, receipt.PlanDigest)
}

func (s remoteServer) inspect(w http.ResponseWriter, ctx context.Context, id, digest string) {
	snapshot, err := s.store.Read()
	if err != nil {
		writeRemoteFailure(w, err)
		return
	}
	op, found := snapshot.Operations[id]
	switch {
	case !found:
		writeRemoteReply(w, http.StatusNotFound, &RemoteError{"request_not_found"})
	case op.Receipt.PlanDigest != digest:
		writeRemoteFailure(w, store.ErrRequestMismatch)
	case op.Stage != store.Reserved:
		writeRemoteReply(w, http.StatusConflict, &RemoteError{"unexpected_stage"})
	default:
		if err := s.store.ConfirmOperation(ctx, op); err != nil {
			writeRemoteFailure(w, err)
			return
		}
		result := PreparedReservation{Peer: s.config.Node, Controller: s.config.Controller.Node, Operation: op}
		for _, reservation := range snapshot.Reservations {
			if reservation.RequestID == id {
				result.Claims = append(result.Claims, reservation.Claim)
			}
		}
		if len(result.Claims) == 0 {
			writeRemoteReply(w, http.StatusServiceUnavailable, &RemoteError{"outcome_unknown"})
			return
		}
		writeRemoteReply(w, http.StatusOK, result)
	}
}

func writeRemoteFailure(w http.ResponseWriter, err error) {
	status, code := http.StatusConflict, ""
	var conflict *store.PortConflict
	switch {
	case errors.Is(err, store.ErrInvalidPlan):
		status, code = http.StatusBadRequest, "invalid_plan"
	case errors.Is(err, store.ErrPlanDigest):
		status, code = http.StatusBadRequest, "plan_digest_mismatch"
	case errors.Is(err, store.ErrRequestMismatch):
		code = "request_mismatch"
	case errors.Is(err, store.ErrStaleRevision):
		code = "stale_revision"
	case errors.Is(err, store.ErrStaleStage):
		code = "unexpected_stage"
	case errors.Is(err, store.ErrStaleFence):
		code = "stale_generation"
	case errors.Is(err, store.ErrOwnerBusy):
		code = "owner_busy"
	case errors.As(err, &conflict):
		code = "port_conflict"
	default:
		status, code = http.StatusServiceUnavailable, "outcome_unknown"
	}
	writeRemoteReply(w, status, &RemoteError{Code: code})
}

func writeRemoteReply(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func readRemoteFile(path string, value any) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := decodeRemoteJSON(file, value, 2*maxRemoteJSON); err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	return nil
}

func writeRemoteFile(path string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return durable.AtomicWrite(path, append(raw, '\n'), 0600)
}

const executorSocket = "/run/neo-tunnel-provision/executor.sock"

func openExecutionAgent(config RemoteAgentConfig, reservationDir string) (http.Handler, error) {
	// A reserve-only journal must remain in its original mode until its
	// reservations can be explicitly migrated.
	snapshot, err := store.New(reservationDir, config.Node.ServerID).Read()
	if err != nil {
		return nil, err
	}
	if snapshot.Revision != 0 {
		return nil, errors.New("execution requires a peer without legacy remote reservations")
	}
	config.Allow = slices.Clone(config.Allow)
	dialer := net.Dialer{Timeout: time.Second}
	client := &http.Client{
		Timeout:       4 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", executorSocket)
		}},
	}
	return remoteServer{config: config, executor: client}, nil
}

func (s remoteServer) forwardExecution(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxRemoteJSON+1))
	if err != nil || len(raw) > maxRemoteJSON {
		writeRemoteReply(w, http.StatusBadRequest, &RemoteError{"invalid_request"})
		return
	}
	request, err := http.NewRequestWithContext(r.Context(), r.Method, "http://executor"+r.URL.Path, bytes.NewReader(raw))
	if err != nil {
		writeRemoteReply(w, http.StatusBadRequest, &RemoteError{"invalid_request"})
		return
	}
	request.Header.Set("Neo-Controller-Server", s.config.Controller.Node.ServerID)
	request.Header.Set("Neo-Controller-Incarnation", s.config.Controller.Node.Incarnation)
	request.Header.Set("Neo-Controller-Certificate", s.config.Controller.Certificate)
	response, err := s.executor.Do(request)
	if err != nil {
		writeRemoteFailure(w, err)
		return
	}
	defer response.Body.Close()
	if r.URL.Path == RemotePrefix+string(RemoteCapabilities) && response.StatusCode == http.StatusOK {
		var caps Capabilities
		if err := decodeRemoteJSON(response.Body, &caps, maxRemoteJSON); err != nil ||
			caps.Peer != s.config.Node || caps.Controller != s.config.Controller.Node {
			writeRemoteFailure(w, errors.New("unexpected executor identity"))
			return
		}
		caps.Operations = s.config.Allow
		writeRemoteReply(w, http.StatusOK, caps)
		return
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxRemoteJSON+1))
	if err != nil || len(body) > maxRemoteJSON {
		writeRemoteFailure(w, errors.New("invalid executor response"))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(response.StatusCode)
	_, _ = w.Write(body)
}
