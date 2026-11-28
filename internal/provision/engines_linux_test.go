//go:build linux

package provision

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"neo-tunnel/internal/domain"
	"neo-tunnel/internal/store"
)

type labEngine struct {
	binary, config string
	args           []string
	port           uint16
	process        *os.Process
}

type labEngines struct {
	engines []*labEngine
}

func (a labEngines) digest() (string, error) {
	hash := sha256.New()
	for _, engine := range a.engines {
		raw, err := os.ReadFile(engine.config)
		if err != nil {
			return "", err
		}
		_, _ = fmt.Fprintf(hash, "%d:", len(raw))
		_, _ = hash.Write(raw)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func engineOwnsPort(ctx context.Context, engine *labEngine) (bool, error) {
	if engine.process == nil {
		return false, nil
	}
	filter := fmt.Sprintf("sport = :%d", engine.port)
	raw, err := exec.CommandContext(ctx, "ss", "-H", "-lntp", filter).Output()
	if err != nil {
		return false, err
	}
	return strings.Contains(string(raw), fmt.Sprintf("pid=%d,", engine.process.Pid)), nil
}

func (a labEngines) Activate(ctx context.Context, work Work) error {
	digest, err := a.digest()
	if err != nil {
		return err
	}
	if digest != work.Operation.ArtifactDigest {
		return errors.New("lab files drifted before activation")
	}
	for _, engine := range a.engines {
		cmd := exec.CommandContext(ctx, engine.binary, engine.args...)
		var output bytes.Buffer
		cmd.Stdout, cmd.Stderr = &output, &output
		if err := cmd.Start(); err != nil {
			return err
		}
		engine.process = cmd.Process
		exited := make(chan error, 1)
		go func() { exited <- cmd.Wait() }()
		timeout, stop := context.WithTimeout(ctx, 5*time.Second)
		ticker := time.NewTicker(25 * time.Millisecond)
		ready := false
		for !ready {
			select {
			case err := <-exited:
				stop()
				ticker.Stop()
				return fmt.Errorf("engine exited: %w (%s)", err, output.String())
			case <-timeout.Done():
				stop()
				ticker.Stop()
				return timeout.Err()
			case <-ticker.C:
				ready, _ = engineOwnsPort(timeout, engine)
			}
		}
		ticker.Stop()
		stop()
	}
	return nil
}

func (a labEngines) Inspect(ctx context.Context, work Work) (Observation, error) {
	for _, engine := range a.engines {
		owned, err := engineOwnsPort(ctx, engine)
		if err != nil || !owned {
			return Observation{}, err
		}
	}
	digest, err := a.digest()
	return Observation{State: Present, Fence: work.Operation.Receipt.Fence, Generation: work.Operation.Generation, Digest: digest}, err
}

func TestLocalFRPHAProxyOwnershipAndExternalBindRace(t *testing.T) {
	frps, haproxy := os.Getenv("NEO_TEST_FRPS"), os.Getenv("NEO_TEST_HAPROXY")
	if frps == "" || haproxy == "" {
		t.Skip("requires the pinned engines in the isolated lab")
	}
	for _, race := range []bool{false, true} {
		name := "owned listeners are applied"
		if race {
			name = "an external bind is not mistaken for readiness"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			listeners := make([]net.Listener, 2)
			ports := make([]uint16, 2)
			for index := range listeners {
				conn, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = conn.Close() })
				listeners[index], ports[index] = conn, uint16(conn.Addr().(*net.TCPAddr).Port)
			}
			frpConfig, haConfig := filepath.Join(dir, "frps.toml"), filepath.Join(dir, "haproxy.cfg")
			files := map[string]string{
				frpConfig: fmt.Sprintf("bindAddr = \"127.0.0.1\"\nbindPort = %d\n", ports[0]),
				haConfig:  fmt.Sprintf("defaults\n    mode tcp\n    timeout connect 1s\n    timeout client 1s\n    timeout server 1s\nfrontend lab\n    bind 127.0.0.1:%d\n", ports[1]),
			}
			for path, text := range files {
				if err := os.WriteFile(path, []byte(text), 0600); err != nil {
					t.Fatal(err)
				}
			}
			adapter := labEngines{engines: []*labEngine{
				{binary: frps, config: frpConfig, args: []string{"-c", frpConfig}, port: ports[0]},
				{binary: haproxy, config: haConfig, args: []string{"-db", "-f", haConfig}, port: ports[1]},
			}}
			t.Cleanup(func() {
				for _, engine := range adapter.engines {
					if engine.process != nil {
						_ = engine.process.Kill()
					}
				}
			})
			digest, err := adapter.digest()
			if err != nil {
				t.Fatal(err)
			}
			plan := store.Plan{ServerID: "iran", OwnerID: "tunnel-a", RequestID: "request-engine", Generation: 1, ArtifactDigest: digest}
			for index, purpose := range []string{"carrier", "ingress"} {
				plan.Claims = append(plan.Claims, domain.Claim{Purpose: purpose, Listener: domain.Listener{
					Namespace: "host", Protocol: "tcp", Address: netip.MustParseAddr("127.0.0.1"), Port: ports[index],
				}})
			}
			for _, listener := range listeners {
				_ = listener.Close()
			}
			s := store.New(dir, "iran")
			receipt, err := s.Reserve(t.Context(), plan, plan.Digest())
			if err != nil {
				t.Fatal(err)
			}
			if race {
				external, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", ports[0]))
				if err != nil {
					t.Fatal(err)
				}
				defer external.Close()
			}
			err = (Local{Store: s, Adapter: adapter}).Resume(t.Context(), receipt)
			expectedStage := store.Applied
			if race {
				expectedStage = store.OutcomeUnknown
				if !errors.Is(err, ErrUnresolved) {
					t.Fatalf("external bind unexpectedly led to activation: %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			reopened, err := store.New(dir, "iran").Read()
			if err != nil || reopened.Operations[receipt.RequestID].Stage != expectedStage || len(reopened.Reservations) != 2 {
				t.Fatalf("unexpected reopened snapshot: %+v (%v)", reopened, err)
			}
		})
	}
}
