package canary

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"time"
)

// CheckEcho uses the backhaul-probe POST /transfer contract on a specific
// loopback ingress and requires the complete challenge back.
func CheckEcho(ctx context.Context, ingress netip.AddrPort) error {
	if !ingress.Addr().IsLoopback() || ingress.Port() == 0 {
		return errors.New("echo requires a loopback ingress")
	}
	challenge := make([]byte, 32)
	rand.Read(challenge)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+ingress.String()+"/transfer", bytes.NewReader(challenge))
	if err != nil {
		return err
	}
	transport := &http.Transport{DisableKeepAlives: true}
	client := http.Client{Transport: transport, Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(response.Body, int64(len(challenge)+1)))
	if err != nil || response.StatusCode != http.StatusOK || !bytes.Equal(reply, challenge) {
		return errors.New("ingress did not return the probe payload")
	}
	return nil
}
