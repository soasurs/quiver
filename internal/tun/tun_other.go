//go:build !linux

package tun

import "errors"

var errUnsupported = errors.New("tun: native TUN devices are only supported on Linux")

// Open returns an unsupported error on non-Linux hosts.
func Open(string, int) (Device, error) {
	return nil, errUnsupported
}

// ConfigureInterface returns an unsupported error on non-Linux hosts.
func ConfigureInterface(string, int, []string, []string, int) error {
	return errUnsupported
}
