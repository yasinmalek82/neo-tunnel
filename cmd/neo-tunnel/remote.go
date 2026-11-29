package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"neo-tunnel/internal/provision"
	"neo-tunnel/internal/store"
)

type remoteConfig struct {
	provision.RemoteClientConfig
	Identity Identity `json:"identity"`
}

func runRemote(ctx context.Context, args []string, output io.Writer) error {
	const usage = "neo-tunnel remote capabilities --config FILE | digest --plan FILE | prepare --config FILE --plan FILE --digest SHA256 | status|resume --config FILE --request ID"
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		_, err := fmt.Fprintln(output, usage)
		return err
	}
	verb := args[0]
	flags := flag.NewFlagSet("remote "+verb, flag.ContinueOnError)
	configPath := flags.String("config", "", "console-provisioned controller configuration")
	var request, planPath, digest string
	switch verb {
	case "capabilities":
	case "digest", "prepare":
		flags.StringVar(&planPath, "plan", "", "peer reservation plan")
		if verb == "prepare" {
			flags.StringVar(&digest, "digest", "", "expected canonical plan SHA-256")
		}
	case "status", "resume":
		flags.StringVar(&request, "request", "", "recorded request ID")
	default:
		return fmt.Errorf("unknown remote command %q", verb)
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || (verb != "digest" && *configPath == "") ||
		((verb == "digest" || verb == "prepare") && planPath == "") || (verb == "prepare" && digest == "") ||
		((verb == "status" || verb == "resume") && request == "") {
		return errors.New(usage)
	}

	var plan store.Plan
	if planPath != "" {
		if err := readJSON(planPath, &plan); err != nil {
			return err
		}
	}
	if verb == "digest" {
		digest := plan.Digest()
		if err := plan.Validate(digest); err != nil {
			return err
		}
		_, err := fmt.Fprintln(output, digest)
		return err
	}

	var config remoteConfig
	if err := readJSON(*configPath, &config); err != nil {
		return err
	}
	tlsConfig, err := config.Identity.tls(false)
	if err != nil {
		return err
	}
	client, err := provision.OpenRemoteClient(config.RemoteClientConfig, tlsConfig)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(output)
	if verb == "capabilities" {
		caps, err := client.Capabilities(ctx)
		if err != nil {
			return err
		}
		return encoder.Encode(caps)
	}
	var result provision.RemoteIntent
	switch verb {
	case "prepare":
		result, err = client.Prepare(ctx, plan, digest)
	case "resume":
		result, err = client.Resume(ctx, request)
	case "status":
		result, err = client.Status(ctx, request)
	}
	if result.Request.Plan.RequestID != "" {
		err = errors.Join(err, encoder.Encode(result))
	}
	return err
}
