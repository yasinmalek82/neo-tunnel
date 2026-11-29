package main

import (
	"strings"
	"testing"
)

func TestRemoteProvisioningHasAnOptInEntryPoint(t *testing.T) {
	err := run(t.Context(), []string{"remote", "bogus"})
	if err == nil || !strings.Contains(err.Error(), "unknown remote command") {
		t.Fatalf("remote arguments should reach the opt-in controller: %v", err)
	}
}
