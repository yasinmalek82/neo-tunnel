package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"
)

const maxLegacyFile = 1 << 20

type legacyServer struct {
	ID             string   `json:"id"`
	Role           string   `json:"role"`
	AgentEndpoints []string `json:"agent_endpoints"`
	KeyFingerprint string   `json:"key_fingerprint,omitempty"`
}

type legacyCandidate struct {
	ID       string `json:"id"`
	Profile  string `json:"profile"`
	Carrier  string `json:"carrier"`
	Revision string `json:"revision"`
	Staged   bool   `json:"staged"`
}

type legacyListener struct {
	Host     string `json:"host"`
	OwnerID  string `json:"owner_id"`
	Purpose  string `json:"purpose"`
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
}

type legacyUnit struct {
	Host    string `json:"host"`
	OwnerID string `json:"owner_id"`
	Name    string `json:"name"`
	State   string `json:"state"`
}

type legacySecretRef struct {
	Host    string `json:"host"`
	OwnerID string `json:"owner_id"`
	Purpose string `json:"purpose"`
	Path    string `json:"path"`
}

type legacyDeferral struct {
	Code   string `json:"code"`
	File   string `json:"file,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type legacyRoute struct {
	Committed string `json:"committed"`
	OnDisk    string `json:"on_disk,omitempty"`
	Runtime   string `json:"runtime,omitempty"`
	Version   string `json:"version"`
}

type legacyInventory struct {
	SchemaVersion int               `json:"schema_version"`
	TunnelID      string            `json:"tunnel_id"`
	Servers       []legacyServer    `json:"servers"`
	Candidates    []legacyCandidate `json:"candidates"`
	Listeners     []legacyListener  `json:"listeners"`
	Units         []legacyUnit      `json:"units"`
	SecretRefs    []legacySecretRef `json:"secret_references"`
	Route         legacyRoute       `json:"route"`
	Deferrals     []legacyDeferral  `json:"deferrals"`
}

func runMigration(ctx context.Context, args []string, output io.Writer) error {
	if len(args) == 0 || args[0] != "inspect" {
		return errors.New("usage: neo-tunnel migration inspect [--iran-dir DIR] [--peer-dir DIR] [--json]")
	}
	flags := flag.NewFlagSet("migration inspect", flag.ContinueOnError)
	iranDir := flags.String("iran-dir", "", "directory containing the Iran host's legacy evidence")
	peerDir := flags.String("peer-dir", "", "directory containing the foreign host's legacy evidence")
	asJSON := flags.Bool("json", false, "write the inventory as JSON")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected migration inspect argument")
	}
	inventory, err := inspectLegacy(ctx, *iranDir, *peerDir)
	if err != nil {
		return err
	}
	if *asJSON {
		encoder := json.NewEncoder(output)
		encoder.SetIndent("", "  ")
		return encoder.Encode(inventory)
	}
	fmt.Fprintf(output, "Tunnel %s\n", inventory.TunnelID)
	for _, server := range inventory.Servers {
		fmt.Fprintf(output, "Host %s %s (%s)\n", server.Role, server.ID, strings.Join(server.AgentEndpoints, ", "))
	}
	for _, candidate := range inventory.Candidates {
		fmt.Fprintf(output, "Candidate %s %s %s\n", candidate.ID, candidate.Profile, asciiConsole(candidate.Carrier))
	}
	fmt.Fprintf(output, "Route committed=%s disk=%s runtime=%s\n", inventory.Route.Committed, inventory.Route.OnDisk, inventory.Route.Runtime)
	for _, listener := range inventory.Listeners {
		fmt.Fprintf(output, "%s %s %s %s:%d owner=%s\n", listener.Host, listener.Purpose,
			listener.Protocol, listener.Address, listener.Port, listener.OwnerID)
	}
	for _, unit := range inventory.Units {
		fmt.Fprintf(output, "%s unit %s state=%s owner=%s\n", unit.Host, unit.Name, unit.State, unit.OwnerID)
	}
	for _, ref := range inventory.SecretRefs {
		fmt.Fprintf(output, "%s %s %s owner=%s\n", ref.Host, ref.Purpose, ref.Path, ref.OwnerID)
	}
	for _, deferral := range inventory.Deferrals {
		fmt.Fprintln(output, strings.TrimSpace("Deferred "+deferral.Code+" "+deferral.File+" "+deferral.Detail))
	}
	return nil
}

func legacyID(kind string, parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(append([]string{"neo-tunnel/legacy/v1", kind}, parts...), "\x00")))
	return kind + "-" + hex.EncodeToString(sum[:16])
}

// Keep parser errors and unknown values out of migration output. Legacy inputs
// may contain inline credentials even when the managed templates use references.
func (i *legacyInventory) deferAdoption(code, file, detail string) {
	i.Deferrals = append(i.Deferrals, legacyDeferral{Code: code, File: file, Detail: detail})
}

func readLegacyFile(name string) ([]byte, error) {
	file, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxLegacyFile {
		return nil, errors.New("unreadable legacy evidence")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxLegacyFile+1))
	if len(data) > maxLegacyFile {
		return nil, errors.New("legacy evidence exceeds limit")
	}
	return data, err
}

func readLegacyJSON(name string, value any) error {
	data, err := readLegacyFile(name)
	if err != nil {
		return err
	}
	return decodeJSON(bytes.NewReader(data), value)
}

func legacyFingerprint(dir string, cfg AgentConfig, live bool) string {
	if !live {
		raw, err := readLegacyFile(filepath.Join(dir, "agent-spki.sha256"))
		if err != nil {
			return ""
		}
		text := strings.TrimSpace(string(raw))
		digest, err := hex.DecodeString(text)
		if err == nil && len(digest) == sha256.Size {
			return hex.EncodeToString(digest)
		}
		return ""
	}
	path := cfg.Identity.Cert
	if path == "" || !strings.HasSuffix(path, ".crt") {
		return ""
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(dir, path)
	}
	raw, err := readLegacyFile(path)
	if err != nil {
		return ""
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return ""
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

func inspectLegacy(ctx context.Context, iranDir, peerDir string) (legacyInventory, error) {
	live := iranDir == ""
	if live {
		iranDir = configHome
	}
	var cfg Config
	if err := readLegacyJSON(filepath.Join(iranDir, "controller.json"), &cfg); err != nil || cfg.validate() != nil {
		return legacyInventory{}, errors.New("controller.json is missing, unreadable or unsupported")
	}
	inventory := legacyInventory{
		SchemaVersion: 1, Listeners: []legacyListener{}, Units: []legacyUnit{},
		SecretRefs: []legacySecretRef{}, Deferrals: []legacyDeferral{},
	}
	iranCfg := inventory.readAgent(iranDir, "iran")
	peerCfg := AgentConfig{}
	if peerDir != "" {
		if info, err := os.Stat(peerDir); err != nil || !info.IsDir() {
			peerDir = ""
		} else {
			peerCfg = inventory.readAgent(peerDir, "foreign")
		}
	}
	iran := inventory.server(iranDir, "iran", []string{cfg.Iran}, iranCfg, live)
	endpoints := []string{cfg.Peer}
	if cfg.PeerFallback != "" {
		endpoints = append(endpoints, cfg.PeerFallback)
	}
	peer := inventory.server(peerDir, "foreign", endpoints, peerCfg, false)
	if peerDir == "" {
		inventory.deferAdoption("peer_unavailable", "foreign", "peer configuration evidence is missing")
	} else {
		inventory.deferAdoption("peer_live_unverified", "foreign", "peer evidence requires live identity and ownership verification")
	}
	if iran.KeyFingerprint != "" && iran.KeyFingerprint == peer.KeyFingerprint {
		inventory.deferAdoption("duplicate_host_identity", "", "both hosts have the same public key")
	}
	inventory.Servers = []legacyServer{iran, peer}
	inventory.TunnelID = legacyID("tunnel", iran.ID, peer.ID)
	inventory.identityRefs(iran.Role, iran.ID, "controller", cfg.Identity)
	hosts := []struct {
		dir string
		legacyServer
		config AgentConfig
	}{
		{iranDir, iran, iranCfg},
		{peerDir, peer, peerCfg},
	}
	for _, host := range hosts {
		if host.dir != "" {
			inventory.hostResources(ctx, host.dir, host.legacyServer, host.config, live && host.Role == "iran")
		}
	}
	names := make([]string, 0, len(cfg.Profiles))
	for name := range cfg.Profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		profile := cfg.Profiles[name]
		candidate := legacyCandidate{legacyID("candidate", inventory.TunnelID, name), name, profile.Carrier, profile.Revision, profile.Staged}
		inventory.Candidates = append(inventory.Candidates, candidate)
		inventory.frpCandidate(iranDir, peerDir, iranCfg, peerCfg, candidate)
	}
	inventory.edge(iranDir, peerDir, cfg)
	inventory.readRoute(ctx, iranDir, cfg, live)
	return inventory, nil
}

func (i *legacyInventory) readAgent(dir, role string) AgentConfig {
	var cfg AgentConfig
	if err := readLegacyJSON(filepath.Join(dir, "agent.json"), &cfg); err != nil || cfg.validate() != nil {
		i.deferAdoption("agent_config_unavailable", role+"/agent.json", "missing, unreadable or unsupported")
		return AgentConfig{}
	}
	return cfg
}

func (i *legacyInventory) server(dir, role string, endpoints []string, agent AgentConfig, live bool) legacyServer {
	fingerprint := ""
	if dir != "" {
		fingerprint = legacyFingerprint(dir, agent, live)
	}
	if fingerprint == "" {
		i.deferAdoption("identity_unverified", role+"/agent.json", "public key fingerprint is unavailable")
		var site siteSettings
		path := filepath.Join(dir, "site.json")
		if live {
			path = filepath.Join(adminHome, "site.json")
		}
		if dir != "" {
			_ = readLegacyJSON(path, &site)
		}
		return legacyServer{ID: legacyID("server", role, endpoints[0], strings.ToLower(site.Host)), Role: role, AgentEndpoints: endpoints}
	}
	return legacyServer{ID: legacyID("server", role, fingerprint), Role: role, AgentEndpoints: endpoints, KeyFingerprint: fingerprint}
}

func (i *legacyInventory) addListener(host, owner, purpose, protocol, address string, port int, file string) {
	addr, err := netip.ParseAddr(address)
	if err != nil || addr.Zone() != "" || port < 1 || port > 65535 {
		i.deferAdoption("unsupported_listener", file, purpose)
		return
	}
	listener := legacyListener{host, owner, purpose, protocol, addr.Unmap().String(), port}
	if !slices.Contains(i.Listeners, listener) {
		i.Listeners = append(i.Listeners, listener)
	}
}

func (i *legacyInventory) addEndpoint(host, owner, purpose, protocol, endpoint, file string) {
	addr, err := netip.ParseAddrPort(endpoint)
	if err != nil {
		i.deferAdoption("unsupported_listener", file, purpose)
		return
	}
	i.addListener(host, owner, purpose, protocol, addr.Addr().String(), int(addr.Port()), file)
}

var legacyRefPath = regexp.MustCompile(`^[a-zA-Z0-9_./-]{1,512}$`)

func (i *legacyInventory) secretRef(host, owner, purpose, path string) {
	if path == "" {
		return
	}
	if !legacyRefPath.MatchString(path) || strings.HasPrefix(filepath.Clean(path), "..") {
		i.deferAdoption("unsupported_secret_reference", host, purpose)
		return
	}
	ref := legacySecretRef{host, owner, purpose, path}
	if !slices.Contains(i.SecretRefs, ref) {
		i.SecretRefs = append(i.SecretRefs, ref)
	}
}

func (i *legacyInventory) identityRefs(host, owner, purpose string, id Identity) {
	i.secretRef(host, owner, purpose+"_ca", id.CA)
	i.secretRef(host, owner, purpose+"_certificate", id.Cert)
	i.secretRef(host, owner, purpose+"_key", id.Key)
}

func (i *legacyInventory) hostResources(ctx context.Context, dir string, server legacyServer, agent AgentConfig, live bool) {
	if agent.Listen != "" {
		i.addEndpoint(server.Role, server.ID, "agent", "tcp", agent.Listen, server.Role+"/agent.json")
		i.identityRefs(server.Role, server.ID, "agent", agent.Identity)
	}
	raw, err := readLegacyFile(filepath.Join(dir, "unit-files.txt"))
	if live {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		raw, err = exec.CommandContext(ctx, "systemctl", "list-unit-files", "--no-legend", "--no-pager", "neo-*.service", "neo.slice").Output()
	}
	if err != nil {
		i.deferAdoption("unit_inventory_unavailable", server.Role+"/unit-files.txt", "unit state requires local evidence")
		return
	}
	stateful := map[string]bool{"enabled": true, "enabled-runtime": true, "active": true, "transient": true}
	knownState := map[string]bool{"static": true, "disabled": true, "masked": true, "masked-runtime": true,
		"indirect": true, "alias": true, "linked": true, "linked-runtime": true, "generated": true, "inactive": true}
	for line := range strings.Lines(string(raw)) {
		fields := strings.Fields(line)
		if len(fields) < 2 || !(unitName.MatchString(fields[0]) || fields[0] == "neo-frp@.service" || fields[0] == "neo.slice") {
			continue
		}
		state := fields[1]
		if !stateful[state] && !knownState[state] {
			state = "unknown"
			i.deferAdoption("unit_state_unverified", server.Role+"/unit-files.txt", fields[0])
		}
		i.Units = append(i.Units, legacyUnit{server.Role, server.ID, fields[0], state})
		if !stateful[state] {
			continue
		}
		switch fields[0] {
		case "neo-dashboard.service":
			i.addEndpoint(server.Role, server.ID, "dashboard", "tcp", "127.0.0.1:8787", server.Role+"/unit-files.txt")
		case "neo-enrollment.service":
			i.addEndpoint(server.Role, server.ID, "enrollment", "tcp", net.JoinHostPort("0.0.0.0", enrollmentPort), server.Role+"/unit-files.txt")
		case "neo-probe.service":
			i.addEndpoint(server.Role, server.ID, "canary", "tcp", "127.0.0.1:18080", server.Role+"/unit-files.txt")
			i.addEndpoint(server.Role, server.ID, "canary", "udp", "127.0.0.1:18080", server.Role+"/unit-files.txt")
		}
	}
}

func (i *legacyInventory) readRoute(ctx context.Context, dir string, cfg Config, live bool) {
	statePath := filepath.Join(dir, "state.json")
	mapPath := filepath.Join(dir, "route.map")
	if live {
		statePath = filepath.Join(cfg.StateDir, "state.json")
		mapPath = cfg.MapFile
	}
	active := Version{Profile: cfg.Initial, ID: "initial"}
	var state State
	if err := readLegacyJSON(statePath, &state); err == nil {
		if _, ok := cfg.Profiles[state.Active.Profile]; ok && legacyRefPath.MatchString(state.Active.ID) {
			active = state.Active
		} else {
			i.deferAdoption("invalid_state", "iran/state.json", "active profile or version is invalid")
		}
		if state.Pending != nil {
			i.deferAdoption("pending_operation", "iran/state.json", "finish legacy recovery before adoption")
		}
		if state.Retiring != "" {
			i.deferAdoption("retiring_candidate", "iran/state.json", "wait for legacy session drain")
		}
	} else if !os.IsNotExist(err) {
		i.deferAdoption("invalid_state", "iran/state.json", "unreadable or unsupported")
	}
	i.Route = legacyRoute{Committed: active.Profile, Version: active.ID}
	if raw, err := readLegacyFile(mapPath); err == nil {
		i.Route.OnDisk = legacyMapPreference(string(raw), cfg.Profiles)
	}
	if i.Route.OnDisk == "" {
		i.deferAdoption("route_map_unavailable", "iran/route.map", "missing, unreadable or unsupported")
	} else if i.Route.OnDisk != active.Profile {
		i.deferAdoption("disk_route_drift", "iran/route.map", "preference differs from the last committed profile")
	}
	if live {
		c := controller{config: cfg}
		if raw, err := c.runtime(ctx, "show map "+cfg.MapFile); err == nil {
			for line := range strings.Lines(raw) {
				fields := strings.Fields(line)
				if len(fields) == 3 && fields[1] == "preference" {
					i.Route.Runtime = legacyMapPreference(strings.Join(fields[1:], " "), cfg.Profiles)
				}
			}
		}
	}
	if i.Route.Runtime == "" {
		i.deferAdoption("runtime_route_unverified", "iran/route.map", "live HAProxy map has not been verified")
	} else if i.Route.Runtime != i.Route.OnDisk {
		i.deferAdoption("runtime_route_drift", "iran/route.map", "runtime and disk preference differ")
	}
}

func legacyMapPreference(raw string, profiles map[string]Profile) string {
	fields := strings.Fields(raw)
	if len(fields) == 2 && fields[0] == "preference" {
		if _, exists := profiles[fields[1]]; exists {
			return fields[1]
		}
	}
	return ""
}
