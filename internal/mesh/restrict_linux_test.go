package mesh

import (
	"runtime"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

// The sandbox test (test/lab/sandbox.sh) shows that the kernel enforces the
// filter. This one shows that it says the right thing on every architecture.
func TestFilter(t *testing.T) {
	arch := map[string]uint32{"amd64": unix.AUDIT_ARCH_X86_64, "arm64": unix.AUDIT_ARCH_AARCH64}[runtime.GOARCH]
	filter := program(arch)
	decide := func(arch, call uint32) uint32 {
		var a uint32
		for pc := 0; ; pc++ {
			i := filter[pc]
			jump := func(yes bool) {
				if yes {
					pc += int(i.Jt)
				} else {
					pc += int(i.Jf)
				}
			}
			switch i.Code {
			case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
				a = map[uint32]uint32{0: call, 4: arch}[i.K]
			case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K:
				jump(a == i.K)
			case unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K:
				jump(a >= i.K)
			case unix.BPF_RET | unix.BPF_K:
				return i.K
			default:
				t.Fatalf("unknown instruction %#x", i.Code)
			}
		}
	}
	const deny = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
	for call := range uint32(1000) {
		want := uint32(unix.SECCOMP_RET_ALLOW)
		if slices.Contains(forbidden, call) {
			want = deny
		}
		if got := decide(arch, call); got != want {
			t.Errorf("call %d: %#x, want %#x", call, got, want)
		}
	}
	if got := decide(arch, 0x40000000|unix.SYS_SOCKET); got != deny {
		t.Errorf("a call under its other number: %#x", got)
	}
	if got := decide(arch+1, unix.SYS_READ); got != unix.SECCOMP_RET_KILL_PROCESS {
		t.Errorf("another architecture: %#x", got)
	}
}
