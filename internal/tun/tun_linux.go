//go:build linux

package tun

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	tunDevice = "/dev/net/tun"
	ifReqSize = 40
)

type linuxTUN struct {
	name string
	mtu  int
	file *os.File
}

// Open opens or creates a Linux Layer-3 TUN device (IFF_TUN | IFF_NO_PI).
func Open(name string, mtu int) (Device, error) {
	if mtu <= 0 {
		mtu = 1300
	}
	fd, err := unix.Open(tunDevice, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("tun: open %s: %w", tunDevice, err)
	}
	var ifr [ifReqSize]byte
	copy(ifr[:unix.IFNAMSIZ], name)
	flags := uint16(unix.IFF_TUN | unix.IFF_NO_PI)
	*(*uint16)(unsafe.Pointer(&ifr[unix.IFNAMSIZ])) = flags

	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TUNSETIFF), uintptr(unsafe.Pointer(&ifr[0]))); errno != 0 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("tun: TUNSETIFF %q: %w", name, errno)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("tun: SetNonblock: %w", err)
	}
	actualName := unix.ByteSliceToString(ifr[:unix.IFNAMSIZ])
	return &linuxTUN{
		name: actualName,
		mtu:  mtu,
		file: os.NewFile(uintptr(fd), tunDevice),
	}, nil
}

func (t *linuxTUN) Name() string             { return t.name }
func (t *linuxTUN) MTU() int                 { return t.mtu }
func (t *linuxTUN) Read(p []byte) (int, error)  { return t.file.Read(p) }
func (t *linuxTUN) Write(p []byte) (int, error) { return t.file.Write(p) }
func (t *linuxTUN) Close() error             { return t.file.Close() }

func findIPBin() string {
	for _, candidate := range []string{"/sbin/ip", "/usr/sbin/ip", "ip"} {
		if p, err := exec.LookPath(candidate); err == nil {
			return p
		}
	}
	return "ip"
}

// ConfigureInterface sets MTU, assigns IP addresses, brings the TUN link up, and adds routes.
func ConfigureInterface(name string, mtu int, addrs []string, routes []string, table int) error {
	ipBin := findIPBin()
	run := func(args ...string) error {
		cmd := exec.Command(ipBin, args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("ip %v: %w (%s)", args, err, string(out))
		}
		return nil
	}
	if mtu > 0 {
		if err := run("link", "set", "dev", name, "mtu", strconv.Itoa(mtu)); err != nil {
			return err
		}
	}
	for _, addr := range addrs {
		var args []string
		if strings.Contains(addr, ":") {
			args = append(args, "-6")
		}
		args = append(args, "addr", "replace", addr, "dev", name)
		if err := run(args...); err != nil {
			return err
		}
	}
	if err := run("link", "set", "dev", name, "up"); err != nil {
		return err
	}
	for _, rt := range routes {
		var args []string
		if strings.Contains(rt, ":") {
			args = append(args, "-6")
		}
		args = append(args, "route", "replace", rt, "dev", name)
		if table > 0 {
			args = append(args, "table", strconv.Itoa(table))
		}
		if err := run(args...); err != nil {
			return err
		}
	}
	return nil
}
