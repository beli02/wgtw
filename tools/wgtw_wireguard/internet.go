package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strings"
)

// One SSH endpoint plus up to sixty independent TURN control endpoints.
const maxInternetBypass = 61
const maxManualBypass = 16

func manualIPv4Prefixes(values []string) ([]netip.Prefix, error) {
	if len(values) > maxManualBypass {
		return nil, errors.New("too many direct IPv4 destinations")
	}
	result := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		if addr, err := netip.ParseAddr(value); err == nil && addr.Is4() {
			result = append(result, netip.PrefixFrom(addr, 32))
			continue
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil || !prefix.Addr().Is4() || prefix.Bits() == 0 || prefix != prefix.Masked() {
			return nil, errors.New("invalid direct IPv4 address or network")
		}
		result = append(result, prefix)
	}
	return result, nil
}

// Install interface routes only. The OS deletes them when this utun closes.
// Keep local networks and the exact TURN/SSH addresses on their existing routes.
func internetPrefixes(bypass []string) ([]netip.Prefix, error) {
	return internetPrefixesWithManual(bypass, nil)
}

func internetPrefixesWithManual(bypass []string, manual []netip.Prefix) ([]netip.Prefix, error) {
	if len(bypass) < 2 || len(bypass) > maxInternetBypass {
		return nil, errors.New("two to sixty-one control bypass addresses required")
	}
	excluded := slices.Clone(manual)
	for _, value := range strings.Fields("0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 198.18.0.0/15 224.0.0.0/3") {
		excluded = append(excluded, netip.MustParsePrefix(value))
	}
	for _, value := range bypass {
		addr, err := netip.ParseAddr(value)
		if err != nil || !addr.Is4() || !addr.IsGlobalUnicast() || addr.IsPrivate() {
			return nil, errors.New("invalid control bypass address")
		}
		host := netip.PrefixFrom(addr, 32)
		if !slices.Contains(excluded, host) {
			excluded = append(excluded, host)
		}
	}
	var result []netip.Prefix
	var visit func(netip.Prefix)
	visit = func(p netip.Prefix) {
		split := false
		for _, x := range excluded {
			if x.Bits() <= p.Bits() && x.Contains(p.Addr()) {
				return
			}
			split = split || p.Contains(x.Addr())
		}
		if !split {
			result = append(result, p)
			return
		}
		bits := p.Bits() + 1
		visit(netip.PrefixFrom(p.Addr(), bits))
		a := p.Addr().As4()
		binary.BigEndian.PutUint32(a[:], binary.BigEndian.Uint32(a[:])|uint32(1)<<(32-bits))
		visit(netip.PrefixFrom(netip.AddrFrom4(a), bits))
	}
	visit(netip.MustParsePrefix("0.0.0.0/0"))
	return result, nil
}

func routeInterface(host string) string {
	out, err := exec.Command("/sbin/route", "-n", "get", host).Output()
	if err != nil {
		return ""
	}
	match := regexp.MustCompile(`(?m)^\s*interface:\s*(\w+)\s*$`).FindSubmatch(out)
	if len(match) != 2 {
		return ""
	}
	return string(match[1])
}

func installInternetRoutes(name string, bypass []string, manual []netip.Prefix) (string, error) {
	routes, err := internetPrefixesWithManual(bypass, manual)
	if err != nil {
		return "", err
	}

	distinctBypass := slices.Clone(bypass)
	slices.Sort(distinctBypass)
	distinctBypass = slices.Compact(distinctBypass)
	physical := routeInterface("default")
	if !regexp.MustCompile(`^en[0-9]+$`).MatchString(physical) {
		return "", errors.New("direct network required for internet mode")
	}
	for _, host := range distinctBypass {
		if routeInterface(host) != physical {
			return "", errors.New("control endpoint does not use direct network")
		}
	}
	// A manual exclusion leaves the current route in place. Check its
	// network address before and after the tunnel routes are installed.
	checkManual := func() bool {
		for _, prefix := range manual {
			if routeInterface(prefix.Addr().String()) != physical {
				return false
			}
		}
		return true
	}
	if !checkManual() {
		return "", errors.New("direct IPv4 destination has no route on the physical interface")
	}
	for _, p := range routes {
		if exec.Command("/sbin/route", "-n", "add", "-net", p.String(), "-interface", name).Run() != nil {
			return "", errors.New("IPv4 interface route setup failed")
		}
	}
	for _, host := range distinctBypass {
		if routeInterface(host) != physical {
			return "", errors.New("control route changed during activation")
		}
	}
	if !checkManual() {
		return "", errors.New("direct IPv4 route changed during activation")
	}
	checked := false
	for _, host := range []string{"1.1.1.1", "9.9.9.9", "8.8.8.8", "208.67.222.222"} {
		if !slices.ContainsFunc(routes, func(p netip.Prefix) bool { return p.Contains(netip.MustParseAddr(host)) }) {
			continue
		}
		if routeInterface(host) != name {
			return "", errors.New("public IPv4 route does not use tunnel")
		}
		checked = true
	}
	if !checked {
		return "", errors.New("direct exclusions leave no public route to verify")
	}
	return physical, nil
}

func installInternetBypass(host, physical string) (bool, error) {
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Is4() || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false, errors.New("invalid control endpoint")
	}
	if !regexp.MustCompile(`^en[0-9]+$`).MatchString(physical) {
		return false, errors.New("direct control route required")
	}
	if exec.Command("/sbin/route", "-n", "add", "-host", host, "-interface", physical).Run() == nil {
		return true, nil
	}
	if routeInterface(host) != physical {
		return false, errors.New("control route exception failed")
	}
	return false, nil
}

func removeInternetBypass(host, physical string) error {
	if exec.Command("/sbin/route", "-n", "delete", "-host", host).Run() != nil &&
		routeInterface(host) == physical {
		return errors.New("owned control route cleanup failed")
	}
	return nil
}
