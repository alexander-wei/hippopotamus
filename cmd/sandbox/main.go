// Command sandbox-exec installs an irreversible per-process network-bind
// restriction, then replaces itself with the requested command.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "hippopotamus sandbox: %v\n", err)
		os.Exit(126)
	}
}

func run(args []string) error {
	if len(args) < 3 || args[0] != "--" {
		return errors.New("expected -- followed by an executable path and command argv")
	}

	executable := args[1]
	command := args[2:]
	if executable == "" || command[0] == "" {
		return errors.New("executable path and argv[0] must be non-empty")
	}
	environment, err := readEnvironmentFD()
	if err != nil {
		return err
	}
	if err := denyBindSyscalls(); err != nil {
		return fmt.Errorf("install bind restriction: %w", err)
	}
	syscall.Umask(0007)
	if err := syscall.Exec(executable, command, environment); err != nil {
		return fmt.Errorf("exec %q: %w", executable, err)
	}
	return nil
}

func readEnvironmentFD() ([]string, error) {
	file := os.NewFile(3, "command-environment")
	if file == nil {
		return nil, errors.New("environment file descriptor 3 is missing")
	}
	data, err := io.ReadAll(file)
	closeErr := file.Close()
	if err != nil {
		return nil, fmt.Errorf("read environment file descriptor: %w", err)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close environment file descriptor: %w", closeErr)
	}

	var environment []string
	for len(data) > 0 {
		separator := bytes.IndexByte(data, 0)
		if separator < 0 {
			return nil, errors.New("environment entry is not NUL-terminated")
		}
		entry := string(data[:separator])
		name, _, ok := strings.Cut(entry, "=")
		if !ok || name == "" {
			return nil, errors.New("invalid environment entry")
		}
		environment = append(environment, entry)
		data = data[separator+1:]
	}
	return environment, nil
}

func denyBindSyscalls() error {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("set no_new_privs: %w", err)
	}

	auditArch, ok := auditArchitecture()
	if !ok {
		return fmt.Errorf("unsupported architecture %q", runtime.GOARCH)
	}

	// Reject compatibility ABIs to keep syscall-number checks unambiguous,
	// deny bind(2), and deny io_uring setup so the filter cannot be bypassed
	// through an alternate asynchronous syscall path.
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 4}, // seccomp_data.arch
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: auditArch, Jt: 1, Jf: 0},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_KILL_PROCESS},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},                          // seccomp_data.nr
		{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, K: 0x40000000, Jt: 0, Jf: 1}, // x32 ABI
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_KILL_PROCESS},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: uint32(unix.SYS_BIND), Jt: 0, Jf: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(syscall.EPERM)},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: uint32(unix.SYS_IO_URING_SETUP), Jt: 0, Jf: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(syscall.EPERM)},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	}
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if err := unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&program)), 0, 0); err != nil {
		return fmt.Errorf("set seccomp filter: %w", err)
	}
	return nil
}

func auditArchitecture() (uint32, bool) {
	switch runtime.GOARCH {
	case "amd64":
		return 0xc000003e, true // AUDIT_ARCH_X86_64
	case "arm64":
		return 0xc00000b7, true // AUDIT_ARCH_AARCH64
	default:
		return 0, false
	}
}
