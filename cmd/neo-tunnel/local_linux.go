package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"neo-tunnel/internal/provision"
	"neo-tunnel/internal/store"
)

func runLocal(ctx context.Context, args []string, output io.Writer) error {
	const usage = "neo-tunnel local plan --manifest FILE | apply --manifest FILE --plan FILE | inspect --request ID | resume|peer-plan --request ID"
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		_, err := fmt.Fprintln(output, usage)
		return err
	}
	verb := args[0]
	flags := flag.NewFlagSet("local "+verb, flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	var manifest, preview, request string
	switch verb {
	case "plan":
		flags.StringVar(&manifest, "manifest", "", "typed instance manifest")
	case "apply":
		flags.StringVar(&manifest, "manifest", "", "typed instance manifest")
		flags.StringVar(&preview, "plan", "", "JSON plan from local plan")
	case "inspect", "resume", "peer-plan":
		flags.StringVar(&request, "request", "", "recorded request ID")
	default:
		return fmt.Errorf("unknown local command %q", verb)
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || ((verb == "plan" || verb == "apply") && manifest == "") ||
		(verb == "apply" && preview == "") || ((verb == "inspect" || verb == "resume" || verb == "peer-plan") && request == "") {
		return errors.New(usage)
	}
	manager, err := provision.OpenSystemd()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	encoder := json.NewEncoder(output)
	if verb == "peer-plan" {
		plan, err := manager.PeerPlan(ctx, request)
		if err != nil {
			return err
		}
		return encoder.Encode(plan)
	}
	if verb == "inspect" || verb == "resume" {
		var report provision.LocalReport
		if verb == "inspect" {
			report, err = manager.InspectRequest(ctx, request)
		} else {
			report, err = manager.Resume(ctx, request)
		}
		if report.RequestID != "" {
			err = errors.Join(err, encoder.Encode(report))
		}
		return err
	}
	config, err := provision.DecodeLocalJSON[provision.Manifest](manifest)
	if err != nil {
		return err
	}
	if verb == "plan" {
		plan, err := manager.Plan(ctx, config)
		if err != nil {
			return err
		}
		return encoder.Encode(plan)
	}
	plan, err := provision.DecodeLocalJSON[store.Plan](preview)
	if err != nil {
		return err
	}
	report, err := manager.Apply(ctx, config, plan)
	if report.RequestID != "" {
		err = errors.Join(err, encoder.Encode(report))
	}
	return err
}
