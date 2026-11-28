package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEnrollmentTokenExpiresAndIsConsumedOnce(t *testing.T) {
	now := time.Now()
	token := "test-token"
	grant := enrollmentGrant{Digest: fmt.Sprintf("%x", sha256.Sum256([]byte(token))), Expires: now.Add(time.Minute)}
	if err := grant.consume("wrong", now); err == nil {
		t.Fatal("accepted wrong token")
	}
	if err := grant.consume(token, now); err != nil {
		t.Fatal(err)
	}
	if err := grant.consume(token, now); err == nil {
		t.Fatal("accepted consumed token")
	}
	expired := enrollmentGrant{Digest: grant.Digest, Expires: now}
	if err := expired.consume(token, now); err == nil {
		t.Fatal("accepted expired token")
	}
}

func TestPilotPersistsAndClosesAfterSevenDays(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC)
	pilot, err := startPilot(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := recordPilot(dir, now.Add(time.Minute), dashboardSnapshot{Iran: &Reading{CPU: .84, At: now.Add(time.Minute), SustainedPressure: true}}); err != nil {
		t.Fatal(err)
	}
	summary, err := readPilotSummary(dir, now.Add(8*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if summary.Pilot.ID != pilot.ID || summary.Active || summary.ObservedMinutes != 1 || summary.IranMinutes != 1 || summary.PeerMinutes != 0 || summary.IranPressureMinutes != 1 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
}

func TestShareableMinuteHasOnlyAllowlistedFields(t *testing.T) {
	r := Reading{At: time.Now(), CPU: .5, Profiles: map[string]GroupReading{"secret-private-host": {}}}
	value := safeMinute(time.Now(), dashboardSnapshot{Iran: &r, Selected: "secret-private-id", Health: map[string]Health{"primary": {State: "DOWN", Detail: "private IP 192.0.2.1"}}})
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("secret")) || bytes.Contains(raw, []byte("192.0.2.1")) {
		t.Fatalf("export leaked input: %s", raw)
	}
}

func TestDashboardRejectsNonLoopbackHostAndMutation(t *testing.T) {
	h := dashboardHandler(t.TempDir())
	for _, tc := range []struct {
		method, host string
		code         int
	}{
		{"GET", "127.0.0.1:8787", 200}, {"GET", "evil.example", 403}, {"POST", "localhost:8787", 405},
	} {
		r := httptest.NewRequest(tc.method, "http://"+tc.host+"/", nil)
		result := httptest.NewRecorder()
		h.ServeHTTP(result, r)
		if result.Code != tc.code {
			t.Errorf("%s %s: got %d want %d", tc.method, tc.host, result.Code, tc.code)
		}
		if tc.code == 200 && (!strings.Contains(result.Body.String(), `dir="rtl"`) || !strings.Contains(result.Body.String(), "نامعلوم")) {
			t.Fatal("missing RTL unavailable state")
		}
	}
}

func TestASCIIConsoleEscapesExternalCharacters(t *testing.T) {
	if got := asciiConsole("Error خطا\n"); got != "Error \\u062e\\u0637\\u0627\n" {
		t.Fatalf("console output %q", got)
	}
}

func TestEnrollmentEndpointIssuesAndConsumesCredentials(t *testing.T) {
	admin, site := t.TempDir(), t.TempDir()
	for _, ca := range []string{"frp-ca", "management-ca"} {
		if err := makeCA(admin, ca); err != nil {
			t.Fatal(err)
		}
	}
	if err := atomicJSON(filepath.Join(admin, "site.json"), siteSettings{Host: "iran.example.net", Bind: "127.0.0.1", Port: 16443, AppPort: 14443}); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(site, "secrets"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"primary.token", "standby.token"} {
		if err := os.WriteFile(filepath.Join(site, "secrets", name), []byte("fixture\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	token := randomToken()
	path := filepath.Join(admin, "grant.json")
	makeGrant := func(at time.Time) {
		t.Helper()
		if err := atomicJSON(path, enrollmentGrant{Digest: fmt.Sprintf("%x", sha256.Sum256([]byte(token))), Expires: at}); err != nil {
			t.Fatal(err)
		}
	}
	csr, _, err := makeCSR()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(enrollmentRequest{FRP: csr, Agent: csr})
	if err != nil {
		t.Fatal(err)
	}
	handler := enrollmentHandler(admin, site)
	request := func(payload []byte) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest("POST", "https://iran.example.net/join", bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+token)
		result := httptest.NewRecorder()
		handler.ServeHTTP(result, req)
		return result
	}
	makeGrant(time.Now().Add(-time.Minute))
	if got := request(payload).Code; got != 401 {
		t.Fatalf("expired token returned %d", got)
	}
	makeGrant(time.Now().Add(time.Minute))
	if got := request(nil).Code; got != 400 {
		t.Fatalf("malformed request returned %d", got)
	}
	first := request(payload)
	if first.Code != 200 {
		t.Fatalf("first enrollment returned %d: %s", first.Code, first.Body.String())
	}
	var out enrollmentReply
	if err := json.Unmarshal(first.Body.Bytes(), &out); err != nil || out.Primary != "fixture" || len(out.Agent) == 0 {
		t.Fatal("missing enrolled credentials")
	}
	if got := request(payload).Code; got != 401 {
		t.Fatalf("replay returned %d", got)
	}

	makeGrant(time.Now().Add(time.Minute))
	requestID := newID()
	retry := func(current http.Handler, body []byte, bearer, id string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest("POST", "https://iran.example.net/join", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Idempotency-Key", id)
		result := httptest.NewRecorder()
		current.ServeHTTP(result, req)
		return result
	}
	first = retry(handler, payload, token, requestID)
	if first.Code != 200 {
		t.Fatalf("first keyed enrollment returned %d", first.Code)
	}
	restarted := enrollmentHandler(admin, site)
	replay := retry(restarted, payload, token, requestID)
	if replay.Code != 200 || replay.Body.String() != first.Body.String() {
		t.Fatalf("replay after restart returned %d or changed the issued credentials", replay.Code)
	}
	if got := retry(restarted, payload, randomToken(), requestID).Code; got != 401 {
		t.Fatalf("replay with the wrong token returned %d", got)
	}
	if got := retry(restarted, payload, token, newID()).Code; got != 401 {
		t.Fatalf("replay with a different request ID returned %d", got)
	}
	newCSR, _, err := makeCSR()
	if err != nil {
		t.Fatal(err)
	}
	different, err := json.Marshal(enrollmentRequest{FRP: newCSR, Agent: csr})
	if err != nil {
		t.Fatal(err)
	}
	if got := retry(restarted, different, token, requestID).Code; got != 401 {
		t.Fatalf("replay with a different CSR returned %d", got)
	}
	if raw, err := os.ReadFile(path); err != nil || bytes.Contains(raw, []byte("fixture")) {
		t.Fatalf("grant unexpectedly cached FRP tokens or is unreadable: %v", err)
	}
	var saved enrollmentGrant
	if err := readJSON(path, &saved); err != nil {
		t.Fatal(err)
	}
	saved.Expires = time.Now().Add(-time.Minute)
	if err := atomicJSON(path, saved); err != nil {
		t.Fatal(err)
	}
	if got := retry(restarted, payload, token, requestID).Code; got != 401 {
		t.Fatalf("expired keyed replay returned %d", got)
	}
}

func TestStageJoinReusesPersistedKeysAndCSRs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "foreign-join.json")
	token := randomToken()
	link := "neo-tunnel://iran.example.net:17005/join?token=" + token + "&pin=" + randomToken()
	first, err := stageJoin(path, link, pendingJoin{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || bytes.Contains(raw, []byte(token)) {
		t.Fatal("staged join is unavailable or persisted the bearer token")
	}
	var disk pendingJoin
	if err := json.Unmarshal(raw, &disk); err != nil {
		t.Fatal(err)
	}
	retry, err := stageJoin(path, link+"\n", disk)
	if err != nil {
		t.Fatal(err)
	}
	if retry.RequestID == "" || retry.RequestID != first.RequestID ||
		!bytes.Equal(retry.FRPKey, first.FRPKey) || !bytes.Equal(retry.AgentKey, first.AgentKey) ||
		csrDigest(*retry.Request) != csrDigest(*first.Request) {
		t.Fatal("restarted join changed its keys, CSRs or request ID")
	}
}

func TestPilotAutomaticallyStartsOnceWhenPathIsReady(t *testing.T) {
	dir := t.TempDir()
	c := controller{
		config: Config{StateDir: dir, Initial: "primary"},
		api:    &http.Client{},
	}
	now := time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC)
	unready := map[string]Health{"primary": {State: "DOWN"}}
	ready := map[string]Health{"primary": {State: "UP", Check: "L7OK"}}
	snapshot, err := c.updateDashboard(t.Context(), dashboardSnapshot{}, unready, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pilotPath(dir)); !os.IsNotExist(err) {
		t.Fatalf("an unready path started a pilot: %v", err)
	}
	now = now.Add(15 * time.Second)
	if _, err := c.updateDashboard(t.Context(), snapshot, ready, now); err != nil {
		t.Fatal(err)
	}
	before, err := readPilotSummary(dir, now)
	if err != nil || !before.Active || before.ObservedMinutes != 1 || !before.Pilot.End.Equal(now.Add(7*24*time.Hour)) {
		t.Fatalf("automatic pilot summary %+v, error %v", before, err)
	}
	later := now.Add(8 * 24 * time.Hour)
	if _, err := c.updateDashboard(t.Context(), dashboardSnapshot{}, ready, later); err != nil {
		t.Fatal(err)
	}
	after, err := readPilotSummary(dir, later)
	if err != nil || after.Active || after.Pilot.ID != before.Pilot.ID {
		t.Fatalf("completion or restart replaced the first pilot: %+v, error %v", after, err)
	}
}

func TestPilotStopBeforeReadinessDisablesAutomaticStart(t *testing.T) {
	dir := t.TempDir()
	if err := runPilot(dir, "stop", true); err != nil {
		t.Fatal(err)
	}
	c := controller{
		config: Config{StateDir: dir, Initial: "primary"},
		api:    &http.Client{},
	}
	now := time.Now()
	ready := map[string]Health{"primary": {State: "UP", Check: "L7OK"}}
	if _, err := c.updateDashboard(t.Context(), dashboardSnapshot{}, ready, now); err != nil {
		t.Fatal(err)
	}
	summary, err := readPilotSummary(dir, now)
	if err != nil || summary.Active || summary.ObservedMinutes != 0 {
		t.Fatalf("pilot started after stop: %+v, error %v", summary, err)
	}
	if _, err := startPilot(dir, now); err != nil {
		t.Fatalf("manual start after stop: %v", err)
	}
}
