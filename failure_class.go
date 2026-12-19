package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"syscall"
)

func IsUsablePublicIPv4(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip.To4())
	if !ok {
		return false
	}
	_, err := validatePublicAddress("", addr)
	return err == nil
}
func providerID(i int) string { return "doh_" + strconv.Itoa(i+1) }
func failureClass(e error) string {
	var invalid *IPRejectError
	var cert *tls.CertificateVerificationError
	switch {
	case e == nil:
		return "ok"
	case errors.As(e, &invalid) && invalid.Reason == "IRAN_SINKHOLE":
		return "IRAN_SINKHOLE"
	case errors.As(e, &cert):
		return "identity"
	case errors.Is(e, context.Canceled):
		return "cancelled"
	case isTimeout(e):
		return "timeout"
	// Winsock WSAECONNRESET / WSAECONNABORTED differ from Go's POSIX errno values.
	case errors.Is(e, syscall.Errno(10054)) || errors.Is(e, syscall.Errno(10053)) || errors.Is(e, syscall.ECONNRESET) || errors.Is(e, syscall.ECONNABORTED) || errors.Is(e, io.EOF) || errors.Is(e, io.ErrUnexpectedEOF):
		return "reset"
	default:
		return "failed"
	}
}
func retryable(e error) bool { f := failureClass(e); return f == "reset" || f == "timeout" }
