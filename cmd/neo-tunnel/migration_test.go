package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type inspectedLegacy struct {
	TunnelID   string `json:"tunnel_id"`
	Candidates []struct {
		ID      string `json:"id"`
		Profile string `json:"profile"`
	} `json:"candidates"`
	Listeners []struct {
		Host     string `json:"host"`
		Protocol string `json:"protocol"`
		Port     int    `json:"port"`
		Purpose  string `json:"purpose"`
	} `json:"listeners"`
	Deferrals []struct {
		Code string `json:"code"`
		File string `json:"file"`
	} `json:"deferrals"`
}

func inspectTestCLI(t *testing.T, args ...string) (inspectedLegacy, string) {
	t.Helper()
	out, err := os.CreateTemp(t.TempDir(), "migration")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	previous := os.Stdout
	os.Stdout = out
	defer func() { os.Stdout = previous }()
	if err := run(t.Context(), append([]string{"migration", "inspect", "--json"}, args...)); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	var result inspectedLegacy
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	return result, string(raw)
}

func legacyExample(t *testing.T) (string, string) {
	t.Helper()
	iran, peer := t.TempDir(), t.TempDir()
	for dir, files := range map[string][]string{
		iran: {"controller.json", "agent.json", "haproxy.cfg", "route.map", "frps-primary.toml", "frps-standby.toml"},
		peer: {"agent.json", "frpc-primary.toml", "frpc-standby.toml"},
	} {
		for _, name := range files {
			data, err := os.ReadFile(filepath.Join("..", "..", "examples", name))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	return iran, peer
}

func TestMigrationInventoryIsRepeatableAndIncludesQUICAuxiliaryTCP(t *testing.T) {
	iran, peer := legacyExample(t)
	args := []string{"--iran-dir", iran, "--peer-dir", peer}
	inventory, first := inspectTestCLI(t, args...)
	_, second := inspectTestCLI(t, args...)
	if first != second || inventory.TunnelID == "" || len(inventory.Candidates) != 2 {
		t.Fatalf("inventory is incomplete or changed across reads: %s", first)
	}
	if inventory.Candidates[0].ID == "" || inventory.Candidates[0].ID == inventory.Candidates[1].ID {
		t.Fatalf("expected distinct stable candidate IDs: %+v", inventory.Candidates)
	}
	for _, expected := range []struct {
		Host     string
		Protocol string
		Port     int
		Purpose  string
	}{
		{"iran", "tcp", 17010, "carrier"},
		{"iran", "udp", 17011, "carrier"},
		{"iran", "tcp", 17013, "metrics"},
		{"iran", "tcp", 17101, "forward"},
		{"iran", "udp", 17101, "forward"},
		{"iran", "tcp", 16443, "ingress"},
		{"foreign", "udp", 18080, "canary"},
	} {
		found := false
		for _, listener := range inventory.Listeners {
			if listener.Host == expected.Host && listener.Protocol == expected.Protocol &&
				listener.Port == expected.Port && listener.Purpose == expected.Purpose {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing listener %+v", expected)
		}
	}
	for _, listener := range inventory.Listeners {
		if listener.Host == "foreign" && listener.Port == 14443 {
			t.Error("customer application destination was attributed to NEO")
		}
	}
}

func TestMigrationDefersPendingAndUnknownDirectivesWithoutDisclosingValues(t *testing.T) {
	iran, _ := legacyExample(t)
	cfg := filepath.Join(iran, "frps-primary.toml")
	data, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, []byte("\ncustomToken = \"inventory-secret-value\"\n")...)
	if err := os.WriteFile(cfg, data, 0600); err != nil {
		t.Fatal(err)
	}
	state := `{"active":{"profile":"primary","id":"initial"},"pending":{"stage":"switching","target":"standby"},"retiring":"standby"}`
	statePath := filepath.Join(iran, "state.json")
	if err := os.WriteFile(statePath, []byte(state), 0600); err != nil {
		t.Fatal(err)
	}
	inventory, raw := inspectTestCLI(t, "--iran-dir", iran)
	if strings.Contains(raw, "inventory-secret-value") {
		t.Fatal("inventory leaked an unrecognized directive's value")
	}
	codes := make(map[string]string)
	for _, deferral := range inventory.Deferrals {
		codes[deferral.Code] = deferral.File
	}
	for _, code := range []string{"peer_unavailable", "pending_operation", "retiring_candidate", "unknown_directive"} {
		if _, ok := codes[code]; !ok {
			t.Errorf("missing deferral %s", code)
		}
	}
	if codes["unknown_directive"] != "iran/frps-primary.toml" {
		t.Errorf("unexpected file for unknown directive: %q", codes["unknown_directive"])
	}
	if after, err := os.ReadFile(statePath); err != nil || string(after) != state {
		t.Fatalf("inspection changed pending state: %q (%v)", after, err)
	}
	if after, err := os.ReadFile(cfg); err != nil || string(after) != string(data) {
		t.Fatalf("inspection changed the custom configuration (%v)", err)
	}
}

func TestMigrationDoesNotFollowCredentialSymlinks(t *testing.T) {
	iran, _ := legacyExample(t)
	bearer := strings.Repeat("d", 64)
	secret := filepath.Join(t.TempDir(), "outside.token")
	if err := os.WriteFile(secret, []byte(bearer), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(iran, "agent-spki.sha256")); err != nil {
		t.Fatal(err)
	}
	_, raw := inspectTestCLI(t, "--iran-dir", iran)
	if strings.Contains(raw, bearer) {
		t.Fatal("legacy evidence symlink let inspection disclose an external credential")
	}
}
