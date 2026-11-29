package durable

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

func TestAtomicWriteFullFilesystemPreservesPriorSnapshot(t *testing.T) {
	mount := os.Getenv("NEO_TEST_FULL_FS")
	if mount == "" {
		t.Skip("requires a small dedicated tmpfs in the isolated lab")
	}
	dir, err := os.MkdirTemp(mount, "snapshot-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "snapshot.json")
	if err := os.WriteFile(path, []byte("prior"), 0600); err != nil {
		t.Fatal(err)
	}
	err = AtomicWrite(path, bytes.Repeat([]byte("x"), 128<<10), 0600)
	if !errors.Is(err, syscall.ENOSPC) || errors.Is(err, ErrUnknownCommit) {
		t.Fatalf("expected definite ENOSPC, got %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != "prior" {
		t.Fatalf("failed write replaced the prior snapshot with %q (%v)", raw, err)
	}
}

func TestAtomicWriteLinuxFailureBoundaries(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux syscall tracing")
	}
	trace, err := exec.LookPath("strace")
	if err != nil {
		t.Skip("requires strace in the isolated lab")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, injection, expectedError, content string
		killed                                  bool
	}{
		{"disk full before rename", "fsync:error=ENOSPC:when=1", "no-space", "prior", false},
		{"kill before rename", "fsync:signal=SIGKILL:when=1", "", "prior", true},
		{"kill after rename", "fsync:signal=SIGKILL:when=2", "", "replacement", true},
		{"directory sync failure after rename", "fsync:error=EIO:when=2", "unknown", "replacement", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "snapshot.json")
			if err := os.WriteFile(path, []byte("prior"), 0600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), trace, "-f", "-qq", "-e", "trace=fsync,renameat,renameat2",
				"-e", "inject="+tc.injection, executable, "-test.run=^TestAtomicWriteTraceChild$")
			cmd.Env = append(os.Environ(), "NEO_TEST_SNAPSHOT="+path, "NEO_TEST_WRITE_ERROR="+tc.expectedError)
			out, err := cmd.CombinedOutput()
			if tc.killed {
				var exit *exec.ExitError
				if !errors.As(err, &exit) || !exit.Sys().(syscall.WaitStatus).Signaled() ||
					exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
					t.Fatalf("expected child killed at the injected syscall (%v)\n%s", err, out)
				}
			} else if err != nil {
				t.Fatalf("unexpected child failure (%v)\n%s", err, out)
			}
			raw, err := os.ReadFile(path)
			if err != nil || string(raw) != tc.content {
				t.Fatalf("persisted data = %q (%v)\n%s", raw, err, out)
			}
		})
	}
}

func TestAtomicWriteTraceChild(t *testing.T) {
	path := os.Getenv("NEO_TEST_SNAPSHOT")
	if path == "" {
		t.Skip("child process helper")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	err := AtomicWrite(path, []byte("replacement"), 0600)
	switch expected := os.Getenv("NEO_TEST_WRITE_ERROR"); expected {
	case "no-space":
		if !errors.Is(err, syscall.ENOSPC) || errors.Is(err, ErrUnknownCommit) {
			t.Fatalf("expected a definite write rejection, got %v", err)
		}
	case "unknown":
		if !errors.Is(err, ErrUnknownCommit) || !errors.Is(err, syscall.EIO) {
			t.Fatalf("expected an ambiguous durable replacement, got %v", err)
		}
	default:
		t.Fatalf("expected process to be killed, got %v", err)
	}
}
