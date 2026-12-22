//go:build !linux && !darwin

package service

import (
	"errors"
	"os/exec"
)

// CanSwitchUser: berpindah user belum didukung di platform ini.
func CanSwitchUser() bool { return false }

// LookupAccount tidak didukung.
func LookupAccount(string) (*Account, error) {
	return nil, errors.New("user selection is not supported on this platform")
}

func checkOwned(string, uint32) error { return errors.New("not supported") }

func runAs(*exec.Cmd, *Account) {}

func loginShellCmd(*exec.Cmd) {}

func selfAccount() *Account { return nil }
