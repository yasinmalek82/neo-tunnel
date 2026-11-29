package provision

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"neo-tunnel/internal/domain"
	"neo-tunnel/internal/durable"
	"neo-tunnel/internal/store"
)

const (
	inventoryFile = "/etc/neo-tunnel-local/inventory.json"
	localState    = "/var/lib/neo-tunnel-local"
	unitDir       = "/etc/systemd/system"
	wantsDir      = unitDir + "/multi-user.target.wants"
)

var (
	ErrInitialCreateOnly = errors.New("initial_create_only: local provisioning requires generation 1")
	localName            = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	localToken           = regexp.MustCompile(`^[a-zA-Z0-9_-]{16,128}$`)
	enginePath           = regexp.MustCompile(`^(/[a-zA-Z0-9_.-]+)+$`)
)

type EnginePin struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type localInventory struct {
	Version     int            `json:"version"`
	ServerID    string         `json:"server_id"`
	Incarnation string         `json:"incarnation,omitempty"`
	Controller  RemoteTrust    `json:"controller,omitempty"`
	FRPC        *EnginePin     `json:"frpc,omitempty"`
	FRPS        EnginePin      `json:"frps"`
	HAProxy     EnginePin      `json:"haproxy"`
	Protected   []domain.Claim `json:"protected_listeners,omitempty"`
}

// Manifest describes the initial, TCP-only Iran-side instance.
type Manifest struct {
	Version    int             `json:"version"`
	RequestID  string          `json:"request_id"`
	OwnerID    string          `json:"owner_id"`
	Generation uint64          `json:"generation"`
	Control    netip.AddrPort  `json:"control"`
	Ingress    netip.AddrPort  `json:"ingress"`
	ProxyPort  uint16          `json:"proxy_port"`
	Token      string          `json:"token"`
	TLS        *CarrierTLS     `json:"tls,omitempty"`
	Service    *netip.AddrPort `json:"service,omitempty"`
}

type instanceBundle struct {
	path     string
	digest   string
	manifest Manifest
	claims   []domain.Claim
	engines  []instanceEngine
}

type instanceEngine struct {
	name, unit, config, configPath, text string
	pin                                  EnginePin
	args, verify                         []string
	claims                               []domain.Claim
	tls                                  []carrierFile
}

func DecodeLocalJSON[T any](path string) (T, error) {
	var value T
	file, err := os.Open(path)
	if err != nil {
		return value, err
	}
	defer file.Close()
	const limit = 64 << 10
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return value, err
	}
	if len(raw) > limit {
		return value, fmt.Errorf("%s exceeds the local JSON size limit", path)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return value, fmt.Errorf("%s: %w", path, err)
	}
	if decoder.Decode(new(any)) != io.EOF {
		return value, fmt.Errorf("%s must contain exactly one JSON value", path)
	}
	return value, nil
}

func (m Manifest) kind() store.PlanKind {
	switch {
	case m.Service != nil:
		return store.CreatePeer
	case m.TLS != nil:
		return store.CreateIngress
	default:
		return ""
	}
}

func (m Manifest) claims() ([]domain.Claim, error) {
	if m.Generation != 1 {
		return nil, ErrInitialCreateOnly
	}
	if m.Version != 1 || !localName.MatchString(m.RequestID) || !localName.MatchString(m.OwnerID) ||
		!localToken.MatchString(m.Token) {
		return nil, errors.New("invalid local manifest version, request ID, owner ID or token")
	}
	if m.Service != nil {
		if m.TLS == nil || m.TLS.ServerName == "" || m.Ingress.IsValid() ||
			!validCarrierAddress(m.Control) || m.ProxyPort < 1024 ||
			m.Service.Addr() != netip.MustParseAddr("127.0.0.1") || m.Service.Port() == 0 {
			return nil, errors.New("invalid outbound FRP manifest")
		}
		return nil, nil
	}
	if m.TLS != nil && (!m.Ingress.Addr().IsLoopback() || m.TLS.ServerName != "") {
		return nil, errors.New("two-host create requires a loopback ingress and server TLS material")
	}
	claims := []domain.Claim{
		tcpClaim("carrier", m.Control),
		tcpClaim("proxy", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), m.ProxyPort)),
		tcpClaim("ingress", m.Ingress),
	}
	for i, claim := range claims {
		addr := claim.Listener.Address
		if claim.Validate() != nil || !addr.Is4() || addr.IsUnspecified() || addr.IsMulticast() ||
			addr == netip.MustParseAddr("255.255.255.255") || claim.Listener.Port < 1024 {
			return nil, fmt.Errorf("%s requires a specific IPv4 address and TCP port >= 1024", claim.Purpose)
		}
		for _, previous := range claims[:i] {
			if claim.Listener.Overlaps(previous.Listener) {
				return nil, errors.New("manifest contains overlapping listeners")
			}
		}
	}
	return claims, nil
}

func tcpClaim(purpose string, addr netip.AddrPort) domain.Claim {
	return domain.Claim{Purpose: purpose, Listener: domain.Listener{
		Address: addr.Addr(), Port: addr.Port(), Namespace: "host", Protocol: "tcp",
	}}
}

func (p EnginePin) check() error {
	if !enginePath.MatchString(p.Path) || filepath.Clean(p.Path) != p.Path ||
		len(p.SHA256) != 2*sha256.Size || strings.ToLower(p.SHA256) != p.SHA256 {
		return errors.New("invalid engine pin")
	}
	if _, err := hex.DecodeString(p.SHA256); err != nil {
		return errors.New("invalid engine pin digest")
	}
	if err := trustedPath(p.Path, false, 0022); err != nil {
		return err
	}
	return p.checkDigest(p.Path)
}

func (p EnginePin) checkDigest(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return err
	}
	if hex.EncodeToString(hash.Sum(nil)) != p.SHA256 {
		return fmt.Errorf("engine digest differs from pin for %s", p.Path)
	}
	return nil
}

func (s Systemd) bundle(m Manifest) (instanceBundle, error) {
	return s.buildBundle(m, "")
}

func (s Systemd) buildBundle(m Manifest, stored string) (instanceBundle, error) {
	claims, err := m.claims()
	if err != nil {
		return instanceBundle{}, err
	}
	if m.Service != nil && s.inventory.FRPC == nil {
		return instanceBundle{}, errors.New("outbound FRP needs a pinned frpc on this host")
	}
	material, err := readCarrierTLS(m.TLS, stored)
	if err != nil {
		return instanceBundle{}, err
	}
	// Hash the rendered artifact set with a fixed placeholder for its own
	// content-addressed directory, then render the final absolute paths.
	engines := s.render(m, claims, "/ARTIFACT_DIR", material)
	spec := struct {
		Manifest      Manifest
		Host, Machine string
		Pins          []EnginePin
		Files         []string
		TLS           []string `json:",omitempty"`
	}{Manifest: m, Host: s.inventory.ServerID, Machine: s.machineID}
	for _, file := range material {
		sum := sha256.Sum256(file.data)
		spec.TLS = append(spec.TLS, hex.EncodeToString(sum[:]))
	}
	for _, engine := range engines {
		spec.Pins = append(spec.Pins, engine.pin)
		spec.Files = append(spec.Files, engine.unit, engine.config, engine.text, engine.unitText())
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		return instanceBundle{}, err
	}
	sum := sha256.Sum256(append([]byte("neo-tunnel/systemd-bundle/v1\x00"), raw...))
	digest := hex.EncodeToString(sum[:])
	path := filepath.Join(localState, "artifacts", digest)
	return instanceBundle{path, digest, m, claims, s.render(m, claims, path, material)}, nil
}

func (s Systemd) render(m Manifest, claims []domain.Claim, dir string, material []carrierFile) []instanceEngine {
	// The request hash gives the owner a distinct unit pair even if a future
	// provisioning mode can accept more than one generation.
	id := sha256.Sum256([]byte(m.RequestID))
	prefix := fmt.Sprintf("neo-m3a-%s-g%d-%x", m.OwnerID, m.Generation, id[:])
	if m.Service != nil {
		engine := instanceEngine{name: "frpc", unit: prefix + "-frpc.service", pin: *s.inventory.FRPC,
			config: "frpc.toml", args: []string{"-c"}, verify: []string{"verify", "-c"}, tls: material}
		engine.configPath = filepath.Join(dir, engine.config)
		engine.args = append(engine.args, engine.runtimeConfig())
		engine.text = fmt.Sprintf("serverAddr = %q\nserverPort = %d\nloginFailExit = false\nauth.method = \"token\"\nauth.token = %q\ntransport.tls.enable = true\ntransport.tls.serverName = %q\n",
			m.Control.Addr().String(), m.Control.Port(), m.Token, m.TLS.ServerName) +
			engine.tlsConfig() +
			fmt.Sprintf("[[proxies]]\nname = %q\ntype = \"tcp\"\nlocalIP = %q\nlocalPort = %d\nremotePort = %d\n",
				m.RequestID, m.Service.Addr().String(), m.Service.Port(), m.ProxyPort)
		return []instanceEngine{engine}
	}
	engines := []instanceEngine{
		{name: "frps", unit: prefix + "-frps.service", pin: s.inventory.FRPS,
			config: "frps.toml", args: []string{"-c"}, verify: []string{"verify", "-c"}, claims: claims[:2],
			text: fmt.Sprintf("bindAddr = %q\nbindPort = %d\nproxyBindAddr = \"127.0.0.1\"\nallowPorts = [{single = %d}]\nmaxPortsPerClient = 1\nauth.method = \"token\"\nauth.token = %q\ntransport.tls.force = true\n",
				m.Control.Addr().String(), m.Control.Port(), m.ProxyPort, m.Token)},
		{name: "haproxy", unit: prefix + "-haproxy.service", pin: s.inventory.HAProxy,
			config: "haproxy.cfg", args: []string{"-db", "-f"}, verify: []string{"-c", "-f"}, claims: claims[2:],
			text: fmt.Sprintf("global\n    nbthread 1\ndefaults\n    mode tcp\n    timeout connect 5s\n    timeout client 1m\n    timeout server 1m\nfrontend ingress\n    bind %s\n    default_backend peer\nbackend peer\n    server frp 127.0.0.1:%d\n",
				m.Ingress, m.ProxyPort)},
	}
	for i := range engines {
		engine := &engines[i]
		engine.configPath = filepath.Join(dir, engine.config)
		engine.args = append(engine.args, engine.runtimeConfig())
	}
	if m.TLS != nil {
		engines[0].tls = material
		engines[0].text += engines[0].tlsConfig()
	}
	return engines
}

func (e instanceEngine) runtimeConfig() string {
	return filepath.Join("/run", e.unit+"."+e.config)
}

func (e instanceEngine) unitText() string {
	var mounts strings.Builder
	for _, file := range e.tls {
		fmt.Fprintf(&mounts, "BindReadOnlyPaths=%s:%s\n", e.configPath+"."+file.name, e.runtimeConfig()+"."+file.name)
	}
	return fmt.Sprintf(`[Unit]
Description=NEO Tunnel local %s
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=exec
Slice=system.slice
DynamicUser=yes
BindReadOnlyPaths=%s:%s
%sExecStart=%s %s
Restart=no
KillMode=control-group
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
`, e.unit, e.configPath, e.runtimeConfig(), mounts.String(), e.pin.Path, strings.Join(e.args, " "))
}

func (b instanceBundle) validate(ctx context.Context) error {
	dir, err := os.MkdirTemp("", "neo-local-validate-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	for _, engine := range b.engines {
		if err := engine.pin.check(); err != nil {
			return err
		}
		path := filepath.Join(dir, engine.config)
		config := engine.text
		for _, file := range engine.tls {
			name := path + "." + file.name
			if err := os.WriteFile(name, file.data, 0600); err != nil {
				return err
			}
			config = strings.ReplaceAll(config, engine.runtimeConfig()+"."+file.name, name)
		}
		if err := os.WriteFile(path, []byte(config), 0600); err != nil {
			return err
		}
		validation, cancel := context.WithTimeout(ctx, 10*time.Second)
		cmd := exec.CommandContext(validation, engine.pin.Path, append(slices.Clone(engine.verify), path)...)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
		raw, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			return fmt.Errorf("%s validation failed: %w (%s)", engine.name, err, strings.ReplaceAll(strings.TrimSpace(string(raw)), b.manifest.Token, "[redacted]"))
		}
	}
	return nil
}

func (b instanceBundle) persist() error {
	if err := secureMkdir(localState); err != nil {
		return err
	}
	if err := secureMkdir(filepath.Dir(b.path)); err != nil {
		return err
	}
	if err := secureMkdir(b.path); err != nil {
		return err
	}
	for _, engine := range b.engines {
		// Only root can traverse the artifact directory. The service gets a
		// read-only bind mount of its own config in its private mount namespace.
		if err := persistArtifact(engine.configPath, []byte(engine.text), 0444); err != nil {
			return err
		}
		for _, file := range engine.tls {
			if err := persistArtifact(engine.configPath+"."+file.name, file.data, 0444); err != nil {
				return err
			}
		}
		if err := persistArtifact(filepath.Join(b.path, engine.unit), []byte(engine.unitText()), 0600); err != nil {
			return err
		}
	}
	// Publish the manifest last. Reserve can only refer to a complete bundle.
	raw, err := json.Marshal(b.manifest)
	if err != nil {
		return err
	}
	return persistArtifact(filepath.Join(b.path, "manifest.json"), raw, 0600)
}

func persistArtifact(path string, expected []byte, mode os.FileMode) error {
	err := verifyArtifact(path, expected, mode)
	if errors.Is(err, os.ErrNotExist) {
		return durable.AtomicWrite(path, expected, mode)
	}
	if err != nil {
		return err
	}
	return durable.ConfirmReplacement(filepath.Dir(path))
}

func verifyArtifact(path string, expected []byte, mode os.FileMode) error {
	if err := trustedPath(path, false, 0777&^mode); err != nil {
		return err
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if info.Mode().Perm() != mode {
		return fmt.Errorf("artifact permissions changed at %s", path)
	}
	raw, err := io.ReadAll(io.LimitReader(file, int64(len(expected)+1)))
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, expected) {
		return fmt.Errorf("artifact drift at %s", path)
	}
	return nil
}

func (s Systemd) loadBundle(work Work) (instanceBundle, error) {
	op := work.Operation
	path := filepath.Join(localState, "artifacts", op.ArtifactDigest, "manifest.json")
	if err := trustedPath(path, false, 0077); err != nil {
		return instanceBundle{}, err
	}
	m, err := DecodeLocalJSON[Manifest](path)
	if err != nil {
		return instanceBundle{}, err
	}
	b, err := s.buildBundle(m, filepath.Dir(path))
	if err != nil {
		return instanceBundle{}, err
	}
	if b.digest != op.ArtifactDigest || m.RequestID != op.Receipt.RequestID ||
		m.OwnerID != op.OwnerID || m.Generation != op.Generation {
		return instanceBundle{}, errors.New("artifact manifest does not match operation identity and digest")
	}
	var reserved []domain.Claim
	for _, r := range work.Reservations {
		reserved = append(reserved, r.Claim)
	}
	if op.Stage != store.Reverted && !slices.Equal(b.claims, reserved) {
		return instanceBundle{}, errors.New("artifact listeners do not match the recorded reservation")
	}
	for _, e := range b.engines {
		if err := verifyArtifact(e.configPath, []byte(e.text), 0444); err != nil {
			return b, err
		}
		if err := verifyArtifact(filepath.Join(b.path, e.unit), []byte(e.unitText()), 0600); err != nil {
			return b, err
		}
		if err := e.pin.check(); err != nil {
			return b, err
		}
	}
	return b, nil
}
