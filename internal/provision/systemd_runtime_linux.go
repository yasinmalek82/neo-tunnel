package provision

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"neo-tunnel/internal/domain"
	"neo-tunnel/internal/durable"
)

const unitProperties = "Id,LoadState,ActiveState,SubState,Job,MainPID,ControlPID,ControlGroup," +
	"FragmentPath,DropInPaths,NeedDaemonReload,Transient,InvocationID"

type systemdUnit struct {
	name    string
	pid     int
	control int
	fields  map[string]string
}

func systemctl(ctx context.Context, args ...string) ([]byte, error) {
	timeout, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(timeout, "/usr/bin/systemctl", append([]string{"--system", "--no-pager"}, args...)...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	raw, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("systemctl %s: %w (%s)", strings.Join(args, " "), err, bytes.TrimSpace(raw))
	}
	return raw, nil
}

func readUnit(ctx context.Context, name string) (systemdUnit, error) {
	raw, err := systemctl(ctx, "show", "--all", "--property="+unitProperties, name)
	if err != nil {
		return systemdUnit{}, err
	}
	fields := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if key, value, ok := strings.Cut(line, "="); ok {
			fields[key] = value
		}
	}
	for _, key := range strings.Split(unitProperties, ",") {
		if _, ok := fields[key]; !ok {
			return systemdUnit{}, fmt.Errorf("systemd omitted %s for %s", key, name)
		}
	}
	mainPID, err := strconv.Atoi(fields["MainPID"])
	controlPID, controlErr := strconv.Atoi(fields["ControlPID"])
	if err != nil || mainPID < 0 || controlErr != nil || controlPID < 0 || fields["Id"] != name {
		return systemdUnit{}, fmt.Errorf("invalid systemd identity for %s", name)
	}
	return systemdUnit{name, mainPID, controlPID, fields}, nil
}

func (u systemdUnit) loaded(path string) bool {
	return u.fields["LoadState"] == "loaded" && u.fields["FragmentPath"] == path &&
		u.fields["DropInPaths"] == "" && u.fields["NeedDaemonReload"] == "no" &&
		u.fields["Transient"] == "no"
}

func (u systemdUnit) idle() bool {
	return (u.fields["ActiveState"] == "inactive" || u.fields["ActiveState"] == "failed") &&
		u.pid == 0 && u.control == 0 && u.fields["Job"] == ""
}

func (u systemdUnit) running(path string) bool {
	return u.loaded(path) && u.fields["ActiveState"] == "active" && u.fields["SubState"] == "running" &&
		u.fields["InvocationID"] != "" && u.fields["ControlGroup"] == "/system.slice/"+u.name && u.pid > 0
}

type tcpSocket struct {
	address netip.AddrPort
	inode   string
}

func tcpListeners() ([]tcpSocket, error) {
	var listeners []tcpSocket
	for _, table := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		file, err := os.Open(table)
		if err != nil {
			return nil, err
		}
		rows, err := parseTCP(bufio.NewScanner(file))
		_ = file.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", table, err)
		}
		listeners = append(listeners, rows...)
	}
	return listeners, nil
}

func parseTCP(scanner *bufio.Scanner) ([]tcpSocket, error) {
	var sockets []tcpSocket
	if !scanner.Scan() || !strings.Contains(scanner.Text(), "local_address") {
		return nil, errors.New("missing TCP table header")
	}
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 {
			return nil, errors.New("invalid TCP table row")
		}
		if fields[3] != "0A" { // TCP_LISTEN
			continue
		}
		address, portText, ok := strings.Cut(fields[1], ":")
		raw, addrErr := hex.DecodeString(address)
		port, portErr := strconv.ParseUint(portText, 16, 16)
		if !ok || addrErr != nil || portErr != nil || (len(raw) != 4 && len(raw) != 16) || fields[9] == "0" {
			return nil, errors.New("invalid listening socket in TCP table")
		}
		for i := 0; i < len(raw); i += 4 {
			binary.BigEndian.PutUint32(raw[i:], binary.NativeEndian.Uint32(raw[i:]))
		}
		ip, _ := netip.AddrFromSlice(raw)
		sockets = append(sockets, tcpSocket{netip.AddrPortFrom(ip.Unmap(), uint16(port)), fields[9]})
	}
	return sockets, scanner.Err()
}

func processSockets(u systemdUnit, engine instanceEngine) (map[string]bool, error) {
	proc := fmt.Sprintf("/proc/%d", u.pid)
	binaryFile, err := os.Stat(engine.pin.Path)
	if err != nil {
		return nil, err
	}
	executable, err := os.Stat(filepath.Join(proc, "exe"))
	if err != nil || !os.SameFile(binaryFile, executable) {
		return nil, fmt.Errorf("%s main PID does not run the pinned engine", u.name)
	}
	cmdline, err := os.ReadFile(filepath.Join(proc, "cmdline"))
	expected := strings.Join(append([]string{engine.pin.Path}, engine.args...), "\x00") + "\x00"
	if err != nil || string(cmdline) != expected {
		return nil, fmt.Errorf("%s main PID has a different command line", u.name)
	}
	group, err := os.ReadFile(filepath.Join(proc, "cgroup"))
	selfNet, selfErr := os.Stat("/proc/self/ns/net")
	processNet, netErr := os.Stat(filepath.Join(proc, "ns/net"))
	if err != nil || !slices.Contains(strings.Split(string(group), "\n"), "0::"+u.fields["ControlGroup"]) ||
		selfErr != nil || netErr != nil || !os.SameFile(selfNet, processNet) {
		return nil, fmt.Errorf("%s main PID has a different cgroup or network namespace", u.name)
	}
	config, err := os.Open(filepath.Join(proc, "root", engine.runtimeConfig()))
	if err != nil {
		return nil, fmt.Errorf("read %s running config: %w", u.name, err)
	}
	raw, err := io.ReadAll(io.LimitReader(config, int64(len(engine.text)+1)))
	_ = config.Close()
	if err != nil || string(raw) != engine.text {
		return nil, fmt.Errorf("%s running config differs from the artifact", u.name)
	}
	for _, file := range engine.tls {
		name := filepath.Join(proc, "root", engine.runtimeConfig()+"."+file.name)
		copy, err := os.Open(name)
		if err != nil {
			return nil, fmt.Errorf("read %s running TLS artifact: %w", u.name, err)
		}
		data, err := io.ReadAll(io.LimitReader(copy, int64(len(file.data)+1)))
		_ = copy.Close()
		if err != nil || !bytes.Equal(data, file.data) {
			return nil, fmt.Errorf("%s running TLS artifact drifted", u.name)
		}
	}
	fds, err := os.ReadDir(filepath.Join(proc, "fd"))
	if err != nil {
		return nil, err
	}
	sockets := make(map[string]bool)
	for _, fd := range fds {
		link, err := os.Readlink(filepath.Join(proc, "fd", fd.Name()))
		if errors.Is(err, os.ErrNotExist) {
			continue // A connection may close during enumeration.
		}
		if err != nil {
			return nil, err
		}
		if inode, ok := strings.CutPrefix(link, "socket:["); ok {
			sockets[strings.TrimSuffix(inode, "]")] = true
		}
	}
	return sockets, nil
}

type engineSample struct {
	unit     systemdUnit
	report   UnitReport
	loaded   bool
	fenced   bool
	bootLink bool
}

func sampleEngines(ctx context.Context, b instanceBundle) ([]engineSample, error) {
	listeners, err := tcpListeners()
	if err != nil {
		return nil, err
	}
	var result []engineSample
	for _, engine := range b.engines {
		unit, err := readUnit(ctx, engine.unit)
		if err != nil {
			return result, err
		}
		fragment := filepath.Join(unitDir, engine.unit)
		want := filepath.Join(wantsDir, engine.unit)
		artifact := filepath.Join(b.path, engine.unit)
		link, err := readLink(fragment)
		if err != nil {
			return result, err
		}
		boot, err := readLink(want)
		if err != nil {
			return result, err
		}
		sample := engineSample{
			unit: unit, loaded: link == artifact && unit.loaded(fragment),
			fenced: link == "/dev/null" && boot == "" && unit.fields["LoadState"] == "masked" &&
				unit.fields["FragmentPath"] == fragment && unit.fields["Transient"] == "no" &&
				unit.fields["DropInPaths"] == "" && unit.fields["NeedDaemonReload"] == "no" &&
				unit.idle() && (unit.fields["ControlGroup"] == "" || unit.fields["ControlGroup"] == "/system.slice/"+unit.name) &&
				emptyCgroup(engine.unit),
			bootLink: boot == fragment,
			report: UnitReport{Name: engine.unit, LoadState: unit.fields["LoadState"],
				ActiveState: unit.fields["ActiveState"], Job: unit.fields["Job"], MainPID: unit.pid},
		}
		var sockets map[string]bool
		if sample.loaded && unit.running(fragment) {
			sockets, err = processSockets(unit, engine)
			if err != nil {
				return append(result, sample), err
			}
		}
		for _, claim := range engine.claims {
			sample.report.Listeners = append(sample.report.Listeners, inspectListener(claim, listeners, sockets, unit.pid))
		}
		result = append(result, sample)
	}
	return result, nil
}

func inspectListener(claim domain.Claim, listeners []tcpSocket, owned map[string]bool, pid int) ListenerReport {
	result := ListenerReport{Claim: claim, State: "missing"}
	for _, socket := range listeners {
		live := tcpClaim(claim.Purpose, socket.address).Listener
		if !claim.Listener.Overlaps(live) {
			continue
		}
		if !owned[socket.inode] || live.Address != claim.Listener.Address {
			return ListenerReport{Claim: claim, State: "other_or_unverified"}
		}
		result.State, result.PID = "owned", pid
	}
	return result
}

func readLink(path string) (string, error) {
	target, err := os.Readlink(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return target, err
}

func emptyCgroup(unit string) bool {
	raw, err := os.ReadFile(filepath.Join("/sys/fs/cgroup/system.slice", unit, "cgroup.events"))
	return errors.Is(err, os.ErrNotExist) ||
		(err == nil && slices.Contains(strings.Split(string(raw), "\n"), "populated 0"))
}

func (s Systemd) observe(ctx context.Context, work Work) (Observation, []UnitReport, error) {
	b, err := s.loadBundle(work)
	if err != nil {
		return Observation{}, nil, err
	}
	samples, err := sampleEngines(ctx, b)
	var reports []UnitReport
	for _, sample := range samples {
		reports = append(reports, sample.report)
	}
	if err != nil {
		return Observation{}, reports, err
	}
	present, absent := true, true
	for _, sample := range samples {
		present = present && sample.loaded && sample.bootLink &&
			sample.unit.running(filepath.Join(unitDir, sample.unit.name)) && sample.unit.fields["Job"] == ""
		absent = absent && sample.fenced
		for _, listener := range sample.report.Listeners {
			present = present && listener.State == "owned"
			absent = absent && listener.State == "missing"
		}
	}
	if !present && !absent {
		return Observation{}, reports, nil
	}
	// Confirm the unit invocation and job state after collecting fd evidence.
	// A queued or replaced invocation cannot prove either final outcome.
	for _, sample := range samples {
		current, err := readUnit(ctx, sample.unit.name)
		if err != nil {
			return Observation{}, reports, err
		}
		for _, property := range strings.Split(unitProperties, ",") {
			if current.fields[property] != sample.unit.fields[property] {
				return Observation{}, reports, nil
			}
		}
	}
	proof := Observation{State: Present, Fence: work.Operation.Receipt.Fence,
		Generation: work.Operation.Generation, Digest: b.digest}
	if absent {
		// A start sent by the previous manager can still reach PID 1. Both
		// persistent masks must survive reboot and prevent that delayed start.
		if err := durable.ConfirmReplacement(unitDir); err != nil {
			return Observation{}, reports, err
		}
		if err := durable.ConfirmReplacement(wantsDir); err != nil {
			return Observation{}, reports, err
		}
		proof.State = FencedAbsent
	}
	return proof, reports, nil
}

func (s Systemd) Inspect(ctx context.Context, work Work) (Observation, error) {
	result, _, err := s.observe(ctx, work)
	return result, err
}
