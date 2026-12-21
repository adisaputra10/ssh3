//go:build !windows

package cli

func enableVT() (restore func()) { return func() {} }
