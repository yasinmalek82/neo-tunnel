package provision

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"neo-tunnel/internal/durable"
)

func (s Systemd) Continue(ctx context.Context, work Work) error {
	// Reuse the same immutable units and leave any queued start intact.
	return s.Activate(ctx, work)
}

func (s Systemd) Activate(ctx context.Context, work Work) error {
	b, err := s.loadBundle(work)
	if err != nil {
		return err
	}
	if err := b.validate(ctx); err != nil {
		return err
	}
	if b.manifest.kind() != "" {
		if err := s.checkCreateListeners(ctx, b); err != nil {
			return err
		}
	}
	samples, err := sampleEngines(ctx, b)
	if err != nil {
		return err
	}
	for _, sample := range samples {
		for _, listener := range sample.report.Listeners {
			if listener.State == "other_or_unverified" {
				return fmt.Errorf("listener %s is occupied or cannot be attributed to %s",
					netip.AddrPortFrom(listener.Claim.Listener.Address, listener.Claim.Listener.Port), sample.unit.name)
			}
		}
		if !sample.loaded && !(sample.unit.fields["LoadState"] == "not-found" && sample.unit.idle()) {
			return fmt.Errorf("unit %s is outside this instance or cannot be verified", sample.unit.name)
		}
	}
	var reload bool
	for i, engine := range b.engines {
		fragment := filepath.Join(unitDir, engine.unit)
		if err := ensureLink(filepath.Join(b.path, engine.unit), fragment); err != nil {
			return err
		}
		if err := ensureLink(fragment, filepath.Join(wantsDir, engine.unit)); err != nil {
			return err
		}
		reload = reload || !samples[i].loaded || !samples[i].bootLink
	}
	if reload {
		if _, err := systemctl(ctx, "daemon-reload"); err != nil {
			return err
		}
	}
	// Verify all definitions before asking PID 1 to start either unit.
	for _, engine := range b.engines {
		unit, err := readUnit(ctx, engine.unit)
		if err != nil {
			return err
		}
		if !unit.loaded(filepath.Join(unitDir, engine.unit)) {
			return fmt.Errorf("systemd loaded a different definition for %s", engine.unit)
		}
	}
	for index, engine := range b.engines {
		if _, err := systemctl(ctx, "start", "--job-mode=fail", engine.unit); err != nil {
			return err
		}
		if err := waitForListeners(ctx, b, index); err != nil {
			return err
		}
	}
	return nil
}

func ensureLink(target, path string) error {
	if err := os.Symlink(target, path); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		current, err := os.Readlink(path)
		if err != nil || current != target {
			return fmt.Errorf("refusing to replace existing systemd path %s", path)
		}
	}
	return durable.ConfirmReplacement(filepath.Dir(path))
}

func waitForListeners(ctx context.Context, b instanceBundle, index int) error {
	wait, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	for {
		samples, err := sampleEngines(wait, b)
		if err != nil {
			return err
		}
		sample := samples[index]
		if sample.unit.fields["ActiveState"] == "failed" {
			return fmt.Errorf("systemd unit %s failed during startup", sample.unit.name)
		}
		ready := sample.loaded && sample.unit.running(filepath.Join(unitDir, sample.unit.name)) && sample.unit.fields["Job"] == ""
		if len(sample.report.Listeners) != 0 {
			ready = sample.report.Listeners[0].State == "owned"
		}
		if index == len(b.engines)-1 {
			// The FRP proxy listener appears only after the peer registers.
			for _, candidate := range samples {
				for _, listener := range candidate.report.Listeners {
					ready = ready && listener.State == "owned"
				}
			}
		}
		if ready {
			return nil
		}
		select {
		case <-wait.Done():
			return fmt.Errorf("listeners for %s: %w", sample.unit.name, wait.Err())
		case <-ticker.C:
		}
	}
}
