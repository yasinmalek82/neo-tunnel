//go:build !linux

package main

import (
	"context"
	"errors"
	"io"
)

func runLocal(context.Context, []string, io.Writer) error {
	return errors.New("local provisioning requires Linux with systemd")
}
