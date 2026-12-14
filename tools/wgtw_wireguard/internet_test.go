package main

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
)

func TestInternetPrefixCoverage(t *testing.T) {
	p, err := internetPrefixes([]string{"193.0.2.9", "198.51.100.15"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		ip     string
		routed bool
	}{
		{"193.0.2.9", false}, {"193.0.2.8", true}, {"193.0.2.10", true},
		{"198.51.100.15", false}, {"198.51.100.16", true},
		{"1.1.1.1", true}, {"203.0.113.1", true},
		{"10.2.3.4", false}, {"100.64.1.1", false}, {"127.0.0.1", false},
		{"169.254.1.1", false}, {"192.168.0.1", false}, {"224.0.0.1", false},
	} {
		count := 0
		for _, r := range p {
			if r.Contains(netip.MustParseAddr(c.ip)) {
				count++
			}
		}
		if count > 1 || (count == 1) != c.routed {
			t.Errorf("%s: %d matching routes", c.ip, count)
		}
	}
	if _, err := internetPrefixes([]string{"::1", "1.1.1.1"}); err == nil {
		t.Fatal("IPv6 control address accepted")
	}
}

func TestParallelInternetBypass(t *testing.T) {
	bypass := []string{"193.0.2.9", "198.51.100.15", "1.1.1.1"}
	routes, err := internetPrefixes(bypass)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range bypass {
		addr := netip.MustParseAddr(host)
		for _, route := range routes {
			if route.Contains(addr) {
				t.Errorf("route %s captures control endpoint %s", route, host)
			}
		}
	}
	for _, host := range []string{"193.0.2.8", "198.51.100.16", "1.1.1.2"} {
		addr := netip.MustParseAddr(host)
		if !slices.ContainsFunc(routes, func(route netip.Prefix) bool { return route.Contains(addr) }) {
			t.Errorf("neighbor %s should still use the tunnel", host)
		}
	}
	oneLane, err := internetPrefixes(bypass[:2])
	if err != nil {
		t.Fatal(err)
	}
	sharedRelay, err := internetPrefixes([]string{bypass[0], bypass[1], bypass[1]})
	if err != nil || !slices.Equal(oneLane, sharedRelay) {
		t.Fatal("two lanes sharing a control address must have the same exclusions as one lane")
	}
	for _, invalid := range [][]string{
		bypass[:1],
		{bypass[0], bypass[1], "relay.example"},
		{bypass[0], bypass[1], "10.0.0.1"},
	} {
		if _, err := internetPrefixes(invalid); err == nil {
			t.Errorf("accepted invalid bypass list %v", invalid)
		}
	}
}

func TestSixtyLaneInternetBypass(t *testing.T) {
	bypass := []string{"1.1.1.1"}
	for i := 1; i <= 60; i++ {
		bypass = append(bypass, fmt.Sprintf("198.51.100.%d", 2*i))
	}
	routes, err := internetPrefixes(bypass)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range bypass {
		if slices.ContainsFunc(routes, func(route netip.Prefix) bool {
			return route.Contains(netip.MustParseAddr(host))
		}) {
			t.Fatalf("route captures %s", host)
		}
	}
	if _, err := internetPrefixes(append(bypass, "9.9.9.9")); err == nil {
		t.Fatal("unbounded bypass list accepted")
	}
}

func TestManualIPv4BypassCoexistsWithControlRoutes(t *testing.T) {
	manual, err := manualIPv4Prefixes([]string{"203.0.113.42", "198.51.100.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	routes, err := internetPrefixesWithManual([]string{"1.2.3.4", "2.3.4.5"}, manual)
	if err != nil {
		t.Fatal(err)
	}
	for addr, wantTunnel := range map[string]bool{
		"203.0.113.42": false, "203.0.113.43": true,
		"198.51.100.0": false, "198.51.100.255": false, "198.51.101.0": true,
		"1.2.3.4": false, "2.3.4.5": false, "9.9.9.9": true,
	} {
		ip := netip.MustParseAddr(addr)
		if got := slices.ContainsFunc(routes, func(p netip.Prefix) bool { return p.Contains(ip) }); got != wantTunnel {
			t.Errorf("%s: tunneled = %t, want %t", addr, got, wantTunnel)
		}
	}
	for _, bad := range []string{"0.0.0.0/0", "203.0.113.1/24", "2001:db8::1", "bad-host"} {
		if _, err := manualIPv4Prefixes([]string{bad}); err == nil {
			t.Errorf("accepted invalid direct destination %q", bad)
		}
	}
}
