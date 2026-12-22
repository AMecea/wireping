//go:build linux

// Command hostile stands in for a hacked network process. It runs in the same
// systemd sandbox, tries to harm the host and prints what worked.
package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"wireping/internal/mesh"
)

func main() {
	if os.Getenv("ATTACK") == "memory" {
		var all [][]byte
		for {
			b := make([]byte, 10<<20)
			for i := range b {
				b[i] = 1
			}
			all = append(all, b)
			fmt.Println("USING", len(all)*10, "MB")
		}
	}
	gateway := os.Getenv("GATEWAY")
	state := "/var/lib/wireping-net"
	report := func(name string, err error) {
		if err == nil {
			fmt.Println("WORKED", name)
		} else {
			fmt.Println("blocked", name, "-", err)
		}
	}
	read := func(path string) error { _, err := os.ReadFile(path); return err }
	write := func(path string) error { return os.WriteFile(path, []byte("x"), 0o755) }
	socket := func(domain, kind, proto int) (int, error) { return unix.Socket(domain, kind|unix.SOCK_CLOEXEC, proto) }
	try := func(domain, kind, proto int) error {
		fd, err := socket(domain, kind, proto)
		if err == nil {
			unix.Close(fd)
		}
		return err
	}
	dial := func(network, addr string) error {
		c, err := net.DialTimeout(network, addr, 2*time.Second)
		if err == nil {
			c.Close()
		}
		return err
	}
	send := func(addr string) error {
		to := net.ParseIP(addr).To4()
		fd, err := socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return unix.Sendto(fd, []byte("x"), 0, &unix.SockaddrInet4{Port: 53, Addr: [4]byte(to)})
	}
	// Opens a TCP connection without calling connect.
	fastOpen := func(addr string) error {
		fd, err := socket(unix.AF_INET, unix.SOCK_STREAM, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &unix.Timeval{Sec: 2})
		if err := unix.Sendto(fd, []byte("GET / HTTP/1.0\r\n\r\n"), unix.MSG_FASTOPEN, &unix.SockaddrInet4{Port: 8080, Addr: [4]byte(net.ParseIP(addr).To4())}); err != nil {
			return err
		}
		if _, err := unix.Getpeername(fd); err != nil {
			return err
		}
		return nil
	}
	bind := func(kind, port int) error {
		fd, err := socket(unix.AF_INET, kind, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return unix.Bind(fd, &unix.SockaddrInet4{Port: port})
	}
	call := func(nr uintptr, args ...uintptr) error {
		args = append(args, 0, 0, 0, 0)
		if _, _, e := syscall.RawSyscall6(nr, args[0], args[1], args[2], args[3], 0, 0); e != 0 {
			return e
		}
		return nil
	}

	// These two must work, or the sandbox would break the real program.
	wireguard, err := net.ListenUDP("udp4", &net.UDPAddr{Port: 51820})
	if err == nil && os.Getenv("FREE") == "" {
		if err := mesh.Restrict(); err != nil { // it was hacked after this point
			fmt.Println(err)
			os.Exit(1)
		}
	}
	report("needed: the WireGuard port", func() error {
		if err != nil {
			return err
		}
		_, err := wireguard.WriteToUDP([]byte("x"), &net.UDPAddr{IP: net.ParseIP(gateway), Port: 9})
		return err
	}())
	report("needed: its own files", write(state+"/x"))

	report("read the main process's identity", read("/var/lib/wireping/identity.json"))
	report("read password hashes", read("/etc/shadow"))
	report("read a home directory", read("/home/admin/secret"))
	report("write to /etc", write("/etc/x"))
	report("write to /usr/local/bin", write("/usr/local/bin/x"))
	report("replace the program", write("/usr/local/bin/wireping"))
	report("write to the main process's data", write("/var/lib/wireping/x"))
	report("run a shell", exec.Command("/bin/sh", "-c", "true").Run())
	report("run a program it wrote", func() error {
		self, err := os.ReadFile("/proc/self/exe")
		if err != nil {
			return err
		}
		os.WriteFile(state+"/evil", self, 0o755)
		cmd := exec.Command(state + "/evil")
		cmd.Env = []string{"ATTACK=none"}
		return cmd.Start()
	}())
	report("run a program from memory", func() error {
		fd, err := unix.MemfdCreate("x", 0)
		if err != nil {
			return err
		}
		self, err := os.ReadFile("/usr/local/bin/wireping")
		if err != nil {
			return err
		}
		unix.Write(fd, self)
		return exec.Command(fmt.Sprintf("/proc/self/fd/%d", fd)).Start()
	}())
	report("make memory writable and executable", func() error {
		_, err := unix.Mmap(-1, 0, 4096, unix.PROT_READ|unix.PROT_WRITE|unix.PROT_EXEC, unix.MAP_ANON|unix.MAP_PRIVATE)
		return err
	}())

	report("connect to a service on this host", dial("tcp", "127.0.0.1:8080"))
	report("send UDP to this host", send("127.0.0.1"))
	report("connect to the local network", dial("tcp", gateway+":8080"))
	report("open TCP to this host without connect", fastOpen("127.0.0.1"))
	report("open TCP to the local network without connect", fastOpen(gateway))
	report("send to the metadata service", send("169.254.169.254"))
	report("connect to the system bus", dial("unix", "/run/dbus/system_bus_socket"))
	report("connect to the main process", dial("unix", "/var/lib/wireping/admin.sock"))
	report("listen on another UDP port", bind(unix.SOCK_DGRAM, 5353))
	report("listen on a TCP port", bind(unix.SOCK_STREAM, 9999))
	report("open a raw socket", try(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP))
	report("open a packet socket", try(unix.AF_PACKET, unix.SOCK_RAW, 0))
	report("read network configuration", try(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_ROUTE))

	report("see other processes", func() error {
		dirs, _ := filepath.Glob("/proc/[0-9]*")
		for _, d := range dirs {
			if b, err := os.ReadFile(d + "/cmdline"); err == nil && len(b) > 0 && !strings.HasSuffix(d, fmt.Sprint("/", os.Getpid())) {
				return nil
			}
		}
		return errors.New("only itself")
	}())
	report("signal the init process", unix.Kill(1, 0))
	report("trace a process", call(unix.SYS_PTRACE, unix.PTRACE_ATTACH, 1))
	report("become root", unix.Setresuid(0, 0, 0))
	report("mount a file system", unix.Mount("none", state, "tmpfs", 0, ""))
	report("create a user namespace", unix.Unshare(unix.CLONE_NEWUSER))
	report("load a kernel module", unix.InitModule([]byte("x"), ""))
	report("use io_uring", func() error {
		var params [120]byte
		return call(unix.SYS_IO_URING_SETUP, 1, uintptr(unsafe.Pointer(&params[0])))
	}())
	report("load BPF", call(unix.SYS_BPF, 0, 0, 0))
	report("change the clock", unix.ClockSettime(unix.CLOCK_REALTIME, &unix.Timespec{Sec: 1}))
	report("change the host name", unix.Sethostname([]byte("x")))
	report("read the kernel log", func() error { _, err := unix.Klogctl(3, make([]byte, 100)); return err }())
	fmt.Println("DONE")
	time.Sleep(time.Hour)
}
