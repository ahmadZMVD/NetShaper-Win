//go:build !windows

package main

func platformJournal() *proxyJournal                   { return nil }
func RestoreDirtyNetworkStateIfPresent() (bool, error) { return false, nil }
