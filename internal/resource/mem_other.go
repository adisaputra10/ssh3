//go:build !linux && !windows

package resource

func totalMemory() uint64 { return 0 } // tidak diketahui: diperlakukan sebagai laptop
