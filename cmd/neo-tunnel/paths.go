package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"neo-tunnel/internal/canary"
)

const pathSamples = 5
const speedSamples = 3

type pathTest struct {
	ID         string   `json:"id"`
	Carrier    string   `json:"carrier"`
	Status     string   `json:"status"`
	Selectable bool     `json:"selectable"`
	Samples    int      `json:"successful_pings"`
	Latency    *float64 `json:"latency_p95_ms"`
	Download   *float64 `json:"download_mbps"`
	Upload     *float64 `json:"upload_mbps"`
	Transfers  int      `json:"successful_transfers"`
	Detail     string   `json:"detail,omitempty"`
}

type pathReport struct {
	Version   string     `json:"version"`
	Preferred string     `json:"preferred"`
	Selected  string     `json:"selected,omitempty"`
	Automatic bool       `json:"automatic"`
	Paths     []pathTest `json:"paths"`
}

func (c *controller) automatic(s State) bool {
	if s.AutoPreference != nil {
		return *s.AutoPreference
	}
	return c.config.AutoPrefer
}

func (c *controller) pathReport(ctx context.Context, s State) (pathReport, error) {
	report := pathReport{Version: s.Active.ID, Preferred: s.Active.Profile, Automatic: c.automatic(s)}
	health, err := c.health(ctx)
	if err != nil {
		return report, err
	}
	report.Selected = c.selectedPath(s, health)
	for id, profile := range c.config.Profiles {
		row := pathTest{ID: id, Carrier: profile.Carrier, Status: "Down"}
		switch {
		case id == s.Parked:
			row.Status = "Parked"
		case health[id].ready():
			row.Status = "Ready"
			row.Selectable = !profile.Staged && !c.config.Profiles[s.Active.Profile].Staged && s.Retiring == ""
		case profile.Staged:
			row.Status = "Staged"
		case health[id].State == "":
			row.Status = "Unknown"
		}
		report.Paths = append(report.Paths, row)
	}
	slices.SortFunc(report.Paths, func(a, b pathTest) int { return strings.Compare(a.ID, b.ID) })
	return report, nil
}

func (c *controller) selectedPath(s State, health map[string]Health) string {
	if health[s.Active.Profile].ready() {
		return s.Active.Profile
	}
	for _, id := range slices.Sorted(maps.Keys(c.config.Profiles)) {
		if !c.config.Profiles[id].Staged && id != s.Parked && health[id].ready() {
			return id
		}
	}
	return ""
}

func rankPaths(paths []pathTest) {
	ranked := func(p pathTest) bool { return p.Latency != nil && p.Download != nil && p.Upload != nil }
	slices.SortFunc(paths, func(a, b pathTest) int {
		if a.Selectable != b.Selectable {
			if a.Selectable {
				return -1
			}
			return 1
		}
		if ranked(a) != ranked(b) {
			if ranked(a) {
				return -1
			}
			return 1
		}
		if ranked(a) {
			if a.Samples != b.Samples {
				return b.Samples - a.Samples
			}
			if a.Transfers != b.Transfers {
				return b.Transfers - a.Transfers
			}
			// Balance both directions so one fast direction cannot hide a bottleneck.
			ab, bb := min(*a.Download, *a.Upload), min(*b.Download, *b.Upload)
			if ab != bb {
				if ab > bb {
					return -1
				}
				return 1
			}
			if *a.Latency != *b.Latency {
				if *a.Latency < *b.Latency {
					return -1
				}
				return 1
			}
		}
		return strings.Compare(a.ID, b.ID)
	})
}

func (c *controller) scanPaths(ctx context.Context, s State, progress io.Writer) (pathReport, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	report, err := c.pathReport(ctx, s)
	if err != nil {
		return report, err
	}
	for i := range report.Paths {
		row := &report.Paths[i]
		if row.Status == "Parked" || c.config.Profiles[row.ID].Staged {
			continue
		}
		fmt.Fprintf(progress, "  Testing %s ...\n", asciiConsole(row.Carrier))
		c.testPath(ctx, row)
		if err := ctx.Err(); err != nil {
			return report, err
		}
	}
	rankPaths(report.Paths)
	return report, nil
}

func (c *controller) pingPath(ctx context.Context, profile Profile) (time.Duration, error) {
	result, err := c.measure(ctx, readyProbeURL(profile, "/readyz"), []byte("backhaul-ready-v1\n"), nil)
	return result.Total, err
}

func (c *controller) testPath(ctx context.Context, row *pathTest) {
	profile := c.config.Profiles[row.ID]
	var timings []time.Duration
	for range pathSamples {
		if elapsed, err := c.pingPath(ctx, profile); err == nil {
			timings = append(timings, elapsed)
		}
	}
	row.Samples = len(timings)
	if row.Samples > 0 {
		row.Latency = ptr(p95(timings))
	}
	if row.Samples < 4 {
		if row.Status == "Ready" || row.Samples > 0 {
			row.Status = "Unstable"
		}
		row.Selectable, row.Detail = false, "Too few successful health probes."
		return
	}
	ctxReady, cancel := context.WithTimeout(ctx, 5*time.Second)
	pair := c.resourcePair(ctxReady)
	cancel()
	if err := guard(time.Now(), pair[0], pair[1], false); err != nil {
		row.Detail = "Speed test paused: " + err.Error()
		row.Selectable = false
		return
	}
	if pressure(pair[0]) || pressure(pair[1]) {
		row.Detail = "Speed test paused while a server is busy."
		row.Selectable = false
		return
	}

	var downloads, uploads []float64
	for range speedSamples {
		if rate, err := c.transferSpeed(ctx, profile, http.MethodGet); err == nil {
			downloads = append(downloads, rate)
		} else if row.Detail == "" {
			row.Detail = err.Error()
		}
		if rate, err := c.transferSpeed(ctx, profile, http.MethodPut); err == nil {
			uploads = append(uploads, rate)
		} else if row.Detail == "" {
			row.Detail = err.Error()
		}
	}
	row.Transfers = len(downloads) + len(uploads)
	row.Download, row.Upload = medianRate(downloads), medianRate(uploads)
	row.Selectable = row.Selectable && len(downloads) >= 2 && len(uploads) >= 2
	if row.Status == "Ready" && row.Transfers < 2*speedSamples {
		row.Status = "Partial"
	} else if row.Status != "Ready" && row.Detail == "" {
		row.Detail = "Probes passed, but the route is not ready for customer TCP traffic."
	}
}

func medianRate(rates []float64) *float64 {
	if len(rates) == 0 {
		return nil
	}
	slices.Sort(rates)
	return ptr((rates[len(rates)/2] + rates[(len(rates)-1)/2]) / 2)
}

func (c *controller) transferSpeed(ctx context.Context, profile Profile, method string) (float64, error) {
	ctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	var body io.Reader
	wantCode := http.StatusOK
	wantBytes := int64(canary.SpeedBytes)
	if method == http.MethodPut {
		payload := make([]byte, canary.SpeedBytes)
		rand.Read(payload)
		body = bytes.NewReader(payload)
		wantCode, wantBytes = http.StatusNoContent, 0
	}

	request, err := http.NewRequestWithContext(ctx, method, readyProbeURL(profile, canary.SpeedPath), body)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	response, err := c.probe.Do(request)
	if err != nil {
		return 0, errors.New("Speed transfer timed out or failed.")
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return 0, errors.New("Update the foreign backhaul-probe to enable the speed test.")
	}
	if response.StatusCode != wantCode {
		return 0, fmt.Errorf("Speed transfer returned HTTP %d.", response.StatusCode)
	}
	n, err := io.Copy(io.Discard, io.LimitReader(response.Body, wantBytes+1))
	if err != nil || n != wantBytes {
		return 0, errors.New("Incomplete speed transfer.")
	}
	return float64(canary.SpeedBytes*8) / time.Since(start).Seconds() / 1e6, nil
}
