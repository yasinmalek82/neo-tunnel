//go:build !linux

package main

import (
	"context"
	"errors"
	"io"

	"neo-tunnel/internal/provision"
)

func createOnSystemd(context.Context, *provision.RemoteClient, string, string, string, provision.PeerPlan, io.Writer) error {
	return errors.New("tunnel-create requires Linux with systemd")
}

func runPeerExecutor(context.Context, []string) error {
	return errors.New("provision-executor requires Linux with systemd")
}
