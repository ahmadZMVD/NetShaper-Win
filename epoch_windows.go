//go:build windows

package main

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

func defaultGateways() []string {
	size := uint32(15 << 10)
	for retry := 0; retry < 3 && size <= 1<<20; retry++ {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_GATEWAYS, 0, first, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if err != nil {
			return nil
		}
		var result []string
		for adapter := first; adapter != nil; adapter = adapter.Next {
			for gateway := adapter.FirstGatewayAddress; gateway != nil; gateway = gateway.Next {
				if ip := gateway.Address.IP(); len(ip) > 0 {
					result = append(result, fmt.Sprintf("%d:%d:%d:%s", adapter.IfIndex, adapter.Ipv4Metric, adapter.Ipv6Metric, ip))
				}
			}
		}
		runtime.KeepAlive(buf)
		return result
	}
	return nil
}
