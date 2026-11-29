//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"

	"neo-tunnel/internal/provision"
)

func createOnSystemd(ctx context.Context, client *provision.RemoteClient, verb, manifest, request string, peer provision.PeerPlan, output io.Writer) error {
	controller, err := provision.OpenCreateController(client)
	if err != nil {
		return err
	}
	var status provision.CreateStatus
	if verb == "start" {
		status, err = controller.Start(ctx, manifest, peer)
	} else {
		status, err = controller.Run(ctx, verb, request)
	}
	if status.RequestID != "" {
		err = errors.Join(err, json.NewEncoder(output).Encode(status))
	}
	return err
}

func runPeerExecutor(ctx context.Context, args []string) error {
	if len(args) != 0 {
		return errors.New("provision-executor takes no arguments")
	}
	return provision.ServePeerExecutor(ctx)
}
