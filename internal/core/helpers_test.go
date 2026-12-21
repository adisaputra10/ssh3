package core_test

import "github.com/adisaputra10/ssh3/internal/core"

func capab() core.Capability {
	return core.Capability{Kinds: []core.ChannelKind{core.KindDirectTCPIP}, Dest: []string{"a:1"}}
}
func roundTrip(c core.Capability) core.Capability {
	return core.CapabilityFromExtensions(core.CapabilityExtensions(c))
}
func roundTripExt(m map[string]string) core.Capability { return core.CapabilityFromExtensions(m) }
