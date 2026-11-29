package main

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestRemoteProvisioningHasAnOptInEntryPoint(t *testing.T) {
	err := run(t.Context(), []string{"remote", "bogus"})
	if err == nil || !strings.Contains(err.Error(), "unknown remote command") {
		t.Fatalf("remote arguments should reach the opt-in controller: %v", err)
	}
}

func TestTwoHostCreateEntryPoint(t *testing.T) {
	err := run(t.Context(), []string{"tunnel-create", "status", "--request", "request", "--config", t.TempDir() + "/missing.json"})
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("create command did not read its config: %v", err)
	}
}
