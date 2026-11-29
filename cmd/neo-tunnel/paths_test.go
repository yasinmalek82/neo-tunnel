package main

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestRankPathsPrefersReliablePathBeforeSpeed(t *testing.T) {
	paths := []pathTest{
		{ID: "offline"},
		{ID: "unavailable", Samples: 5, Download: ptr(120.0), Upload: ptr(100.0), Latency: ptr(30.0)},
		{ID: "fast-with-errors", Selectable: true, Samples: 4, Download: ptr(120.0), Upload: ptr(100.0), Latency: ptr(30.0)},
		{ID: "slow", Selectable: true, Samples: 5, Download: ptr(25.0), Upload: ptr(20.0), Latency: ptr(25.0)},
		{ID: "fast", Selectable: true, Samples: 5, Download: ptr(70.0), Upload: ptr(50.0), Latency: ptr(30.0)},
	}
	rankPaths(paths)
	var ids []string
	for _, path := range paths {
		ids = append(ids, path.ID)
	}
	want := []string{"fast", "slow", "fast-with-errors", "unavailable", "offline"}
	if !reflect.DeepEqual(ids, want) {
		t.Fatalf("got %v, want %v", ids, want)
	}
}

func TestQualityTrackerRequiresSustainedDegradation(t *testing.T) {
	now := time.Now()
	active := Version{ID: "v1", Profile: "primary", Activated: now.Add(-time.Hour)}
	tracker := qualityTracker{}
	slow := map[string]time.Duration{"primary": 350 * time.Millisecond, "standby": 100 * time.Millisecond}
	healthy := map[string]time.Duration{"primary": 110 * time.Millisecond, "standby": 100 * time.Millisecond}
	for i, timings := range []map[string]time.Duration{slow, healthy, slow, slow, slow} {
		got := tracker.observe(now.Add(time.Duration(i)*5*time.Second), active, timings)
		want := ""
		if i == 4 {
			want = "standby"
		}
		if got != want {
			t.Fatalf("sample %d selected %q, want %q", i, got, want)
		}
	}
	active = Version{ID: "v2", Profile: "standby", Activated: now.Add(20 * time.Second)}
	for i := 5; i < 9; i++ {
		got := tracker.observe(now.Add(time.Duration(i)*5*time.Second), active,
			map[string]time.Duration{"standby": 400 * time.Millisecond, "primary": 80 * time.Millisecond})
		if got != "" {
			t.Fatal("switched during cooldown")
		}
	}
}

func TestMenuRetainsNumericShortcutsAndArrowSelection(t *testing.T) {
	for _, keys := range []string{"2", "\x1b[B\r", "\x1bOB\n"} {
		got, err := chooseMenuInput(strings.NewReader(keys), func(int) {}, 3, 0)
		if err != nil || got != 1 {
			t.Fatalf("keys %q chose %d: %v", keys, got, err)
		}
	}
	var screen bytes.Buffer
	renderMenu(&screen, menuView{Title: "NEO Tunnel", Actions: []string{"Set up Iran", "Join foreign server"}}, 1, 36, 10, false)
	if !strings.Contains(screen.String(), "> 2  Join foreign server") {
		t.Fatalf("the highlighted choice is missing: %q", screen.String())
	}
}
