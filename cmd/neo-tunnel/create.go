package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"neo-tunnel/internal/provision"
)

func runTunnelCreate(ctx context.Context, args []string, output io.Writer) error {
	const usage = "neo-tunnel tunnel-create start --config FILE --manifest FILE --peer-plan FILE | status|resume|abort --config FILE --request ID"
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		_, err := fmt.Fprintln(output, usage)
		return err
	}
	verb := args[0]
	flags := flag.NewFlagSet("tunnel-create "+verb, flag.ContinueOnError)
	configPath := flags.String("config", "", "controller mTLS and peer pin configuration")
	var manifest, preview, request string
	switch verb {
	case "start":
		flags.StringVar(&manifest, "manifest", "", "absolute path to private Iran manifest")
		flags.StringVar(&preview, "peer-plan", "", "exported peer plan")
	case "status", "resume", "abort":
		flags.StringVar(&request, "request", "", "durable creation request ID")
	default:
		return fmt.Errorf("unknown tunnel-create command %q", verb)
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || *configPath == "" ||
		(verb == "start" && (manifest == "" || preview == "")) ||
		(verb != "start" && request == "") {
		return errors.New(usage)
	}
	var config remoteConfig
	if err := readJSON(*configPath, &config); err != nil {
		return err
	}
	identity, err := config.Identity.tls(false)
	if err != nil {
		return err
	}
	client, err := provision.OpenRemoteClient(config.RemoteClientConfig, identity)
	if err != nil {
		return err
	}
	var peer provision.PeerPlan
	if preview != "" {
		if err := readJSON(preview, &peer); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	return createOnSystemd(ctx, client, verb, manifest, request, peer, output)
}
