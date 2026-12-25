package model

import "testing"

func TestWithoutIPv6IsIdempotentAndNonMutating(t *testing.T) {
	n := &Network{
		Interfaces:     []NetIface{{Name: "eth0", Addrs: []string{"10.0.0.2/24", "fe80::1/64"}}},
		Gateway:        "fe80::ffff",
		DNS:            []string{"10.0.0.1", "2001:db8::1"},
		Neighbors:      []Neighbor{{IP: "10.0.0.1"}, {IP: "fe80::2"}},
		DockerNetworks: []DockerNet{{Name: "b", Subnets: []string{"172.17.0.0/16", "fd00::/64"}}},
	}
	h := n.WithoutIPv6()
	if len(n.DNS) != 2 || n.Gateway == "" || len(n.Interfaces[0].Addrs) != 2 {
		t.Fatal("receiver was modified")
	}
	if h.IPv6Hidden == nil || h.IPv6Hidden.Total != 5 || h.IPv6Hidden.DNSServers != 1 || h.IPv6Hidden.Gateway != 1 ||
		h.IPv6Hidden.InterfaceAddrs != 1 || h.IPv6Hidden.DockerSubnets != 1 || h.IPv6Hidden.Neighbors != 1 {
		t.Fatalf("counts: %+v", h.IPv6Hidden)
	}
	if !h.Interfaces[0].IPv6 || !h.DockerNetworks[0].IPv6 || len(h.DNS) != 1 || h.Gateway != "" || len(h.Neighbors) != 1 {
		t.Fatalf("not hidden: %+v", h)
	}
	if h2 := h.WithoutIPv6(); h2.IPv6Hidden.Total != 5 {
		t.Fatalf("second pass changed counts: %+v", h2.IPv6Hidden)
	}
	if (&Network{DNS: []string{"1.1.1.1"}}).WithoutIPv6().IPv6Hidden != nil {
		t.Fatal("no IPv6 entries: no hidden note expected")
	}
}
