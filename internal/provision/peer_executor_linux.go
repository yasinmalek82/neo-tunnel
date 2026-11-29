package provision

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"neo-tunnel/internal/store"
)

const peerConfigDir = "/etc/neo-tunnel-local/peer"

// PeerPlan previews the exact package that the privileged executor will load.
func (s Systemd) PeerPlan(ctx context.Context, request string) (PeerPlan, error) {
	m, err := readPeerManifest(request)
	if err != nil {
		return PeerPlan{}, err
	}
	target := RemoteNode{s.inventory.ServerID, s.inventory.Incarnation}
	if !target.valid() {
		return PeerPlan{}, errors.New("peer execution requires a configured incarnation")
	}
	plan, err := s.Plan(ctx, m)
	return PeerPlan{Target: target, Plan: plan, Carrier: m.Control, ProxyPort: m.ProxyPort}, err
}

func readPeerManifest(request string) (Manifest, error) {
	if !localName.MatchString(request) {
		return Manifest{}, store.ErrInvalidPlan
	}
	path := filepath.Join(peerConfigDir, request+".json")
	if err := trustedPath(path, false, 0077); err != nil {
		return Manifest{}, errors.Join(store.ErrInvalidPlan, err)
	}
	m, err := DecodeLocalJSON[Manifest](path)
	if err != nil || m.RequestID != request || m.kind() != store.CreatePeer {
		return Manifest{}, errors.Join(store.ErrInvalidPlan, err)
	}
	return m, nil
}

type peerExecutor struct {
	system     Systemd
	target     RemoteNode
	controller RemoteTrust
}

func ServePeerExecutor(ctx context.Context) error {
	system, err := OpenSystemd()
	if err != nil {
		return err
	}
	target := RemoteNode{system.inventory.ServerID, system.inventory.Incarnation}
	controller := system.inventory.Controller
	if !target.valid() || !controller.valid() || controller.Node.ServerID == target.ServerID || system.inventory.FRPC == nil {
		return errors.New("invalid root peer executor inventory")
	}
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
		return errors.New("peer executor must be socket-activated by systemd")
	}
	file := os.NewFile(3, "executor")
	listener, err := net.FileListener(file)
	_ = file.Close()
	if err != nil {
		return err
	}
	defer listener.Close()
	if listener.Addr().Network() != "unix" || listener.Addr().String() != executorSocket {
		return errors.New("unexpected executor socket")
	}
	server := http.Server{
		Handler: peerExecutor{system, target, controller}, ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout: 4 * time.Second, WriteTimeout: 42 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 4096,
	}
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	err = server.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (p peerExecutor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Neo-Controller-Server") != p.controller.Node.ServerID ||
		r.Header.Get("Neo-Controller-Incarnation") != p.controller.Node.Incarnation ||
		r.Header.Get("Neo-Controller-Certificate") != p.controller.Certificate {
		writeRemoteReply(w, http.StatusForbidden, &RemoteError{"forbidden"})
		return
	}
	action := RemoteAction(strings.TrimPrefix(r.URL.Path, RemotePrefix))
	if r.URL.Path != RemotePrefix+string(action) {
		writeRemoteReply(w, http.StatusNotFound, &RemoteError{"unknown_operation"})
		return
	}
	if action == RemoteCapabilities && r.Method == http.MethodGet {
		snapshot, err := p.system.store.Read()
		if err != nil {
			writeRemoteFailure(w, err)
			return
		}
		writeRemoteReply(w, http.StatusOK, Capabilities{Version: remoteVersion, Peer: p.target,
			Controller: p.controller.Node, Revision: snapshot.Revision})
		return
	}
	if r.Method != http.MethodPost {
		writeRemoteReply(w, http.StatusMethodNotAllowed, &RemoteError{"wrong_method"})
		return
	}
	ctx, cancel := createExecutionContext(r.Context())
	defer cancel()
	unlock, err := p.system.lock(ctx)
	if err != nil {
		writeRemoteFailure(w, err)
		return
	}
	defer unlock()
	var id, digest string
	switch action {
	case RemotePrepare:
		var request PrepareRequest
		if err := decodeRemoteJSON(r.Body, &request, maxRemoteJSON); err != nil || request.Plan.Kind != store.CreatePeer {
			writeRemoteReply(w, http.StatusBadRequest, &RemoteError{"invalid_request"})
			return
		}
		if request.Target != p.target || request.Plan.ServerID != p.target.ServerID {
			writeRemoteReply(w, http.StatusConflict, &RemoteError{"wrong_target"})
			return
		}
		if err := request.Plan.Validate(request.PlanDigest); err != nil {
			writeRemoteFailure(w, err)
			return
		}
		id, digest = request.Plan.RequestID, request.PlanDigest
		snapshot, err := p.system.store.Read()
		if err != nil {
			writeRemoteFailure(w, err)
			return
		}
		if _, exists := snapshot.Operations[id]; !exists {
			m, err := readPeerManifest(id)
			if err == nil {
				_, err = p.system.reserve(ctx, m, request.Plan)
			}
			if err != nil {
				writeRemoteFailure(w, err)
				return
			}
		}
	case RemoteInspect:
		var request InspectRequest
		if err := decodeRemoteJSON(r.Body, &request, maxRemoteJSON); err != nil ||
			!localName.MatchString(request.RequestID) || !validRemoteDigest(request.PlanDigest) {
			writeRemoteReply(w, http.StatusBadRequest, &RemoteError{"invalid_request"})
			return
		}
		if request.Target != p.target {
			writeRemoteReply(w, http.StatusConflict, &RemoteError{"wrong_target"})
			return
		}
		id, digest = request.RequestID, request.PlanDigest
	case RemoteActivate, RemoteAbort:
		var request executionRequest
		if err := decodeRemoteJSON(r.Body, &request, maxRemoteJSON); err != nil {
			writeRemoteReply(w, http.StatusBadRequest, &RemoteError{"invalid_request"})
			return
		}
		if request.Target != p.target {
			writeRemoteReply(w, http.StatusConflict, &RemoteError{"wrong_target"})
			return
		}
		_, op, err := p.system.createOperation(ctx, request.Receipt, store.CreatePeer)
		if err == nil {
			if action == RemoteAbort {
				err = p.system.abortCreate(ctx, request.Receipt, store.CreatePeer)
			} else if op.Stage == store.Reverting || op.Stage == store.Reverted {
				err = store.ErrStaleStage
			} else {
				_, err = p.system.resume(ctx, request.Receipt)
			}
		}
		if err != nil {
			writeRemoteFailure(w, err)
			return
		}
		id, digest = request.Receipt.RequestID, request.Receipt.PlanDigest
	default:
		writeRemoteReply(w, http.StatusNotFound, &RemoteError{"unknown_operation"})
		return
	}
	p.observe(w, ctx, id, digest, action != RemotePrepare)
}

func (p peerExecutor) observe(w http.ResponseWriter, ctx context.Context, id, digest string, live bool) {
	snapshot, err := p.system.store.Read()
	if err != nil {
		writeRemoteFailure(w, err)
		return
	}
	op, ok := snapshot.Operations[id]
	if !ok {
		writeRemoteReply(w, http.StatusNotFound, &RemoteError{"request_not_found"})
		return
	}
	if op.Kind != store.CreatePeer || op.Receipt.PlanDigest != digest {
		writeRemoteFailure(w, store.ErrRequestMismatch)
		return
	}
	if err := p.system.store.ConfirmOperation(ctx, op); err != nil {
		writeRemoteFailure(w, err)
		return
	}
	reply := executionEvidence{Peer: p.target, Controller: p.controller.Node, Operation: op, Observation: "Unverified"}
	if live && op.Stage != store.Reserved {
		report, err := p.system.InspectRequest(ctx, id)
		if err == nil && report.Result == op.Stage {
			reply.Observation = report.Observation
		}
	}
	writeRemoteReply(w, http.StatusOK, reply)
}
