package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type config struct {
	PrivateKeyFile string   `json:"private_key_file"`
	PeerPublicKey  string   `json:"peer_public_key"`
	LocalIP        string   `json:"local_ip"`
	PeerIP         string   `json:"peer_ip"`
	ListenPort     uint16   `json:"listen_port"`
	EndpointPort   uint16   `json:"endpoint_port"`
	ProbePort      uint16   `json:"probe_port"`
	MTU            int      `json:"mtu"`
	InternetBypass []string `json:"internet_bypass,omitempty"`
	DirectIPv4     []string `json:"direct_ipv4,omitempty"`
}

func protected(path string, cap int, owner int) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("protected file open failed")
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0077 != 0 || int(st.Uid) != owner {
		return nil, errors.New("protected regular file required")
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(cap+1)))
	if err != nil || len(data) == 0 || len(data) > cap {
		return nil, errors.New("protected file bounds")
	}
	return data, nil
}

func load(path string) (config, string, error) {
	var c config
	data, err := protected(path, 4096, os.Geteuid())
	if err != nil {
		return c, "", err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF {
		return c, "", errors.New("invalid profile")
	}
	local, e1 := netip.ParseAddr(c.LocalIP)
	peer, e2 := netip.ParseAddr(c.PeerIP)
	if e1 != nil || e2 != nil || !local.Is4() || !peer.Is4() || !local.IsPrivate() || !peer.IsPrivate() || local == peer || c.MTU != 1120 || c.ListenPort < 1024 || c.EndpointPort < 1024 || c.ListenPort == c.EndpointPort || c.ProbePort < 1024 {
		return c, "", errors.New("invalid fixed tunnel profile")
	}
	pub, err := base64.StdEncoding.DecodeString(c.PeerPublicKey)
	if err != nil || len(pub) != 32 {
		return c, "", errors.New("invalid peer public key")
	}
	key, err := protected(c.PrivateKeyFile, 256, os.Geteuid())
	if err != nil {
		return c, "", err
	}
	secret, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(key)))
	if err != nil || len(secret) != 32 {
		return c, "", errors.New("invalid private key file")
	}
	// No key/config text is printed, including on an IpcSet failure.
	allowed := c.PeerIP + "/32"
	manual, err := manualIPv4Prefixes(c.DirectIPv4)
	if err != nil || (len(manual) != 0 && c.InternetBypass == nil) {
		return c, "", errors.New("invalid direct IPv4 settings")
	}
	for _, prefix := range manual {
		if prefix.Contains(local) || prefix.Contains(peer) {
			return c, "", errors.New("direct IPv4 exclusion overlaps the tunnel's address")
		}
	}
	if c.InternetBypass != nil {
		if _, err := internetPrefixesWithManual(c.InternetBypass, manual); err != nil {
			return c, "", err
		}
		allowed = "0.0.0.0/0"
	}
	text := "private_key=" + hex.EncodeToString(secret) + "\nlisten_port=" + strconv.Itoa(int(c.ListenPort)) + "\nreplace_peers=true\npublic_key=" + hex.EncodeToString(pub) + "\nreplace_allowed_ips=true\nallowed_ip=" + allowed + "\nendpoint=127.0.0.1:" + strconv.Itoa(int(c.EndpointPort)) + "\npersistent_keepalive_interval=25\n"
	for i := range secret {
		secret[i] = 0
	}
	for i := range key {
		key[i] = 0
	}
	return c, text, nil
}

func metrics(dev *device.Device) []byte {
	text, err := dev.IpcGet()
	if err != nil {
		return []byte(`{"unavailable":true}`)
	}
	values := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok && (key == "last_handshake_time_sec" || key == "tx_bytes" || key == "rx_bytes") {
			values[key] = value
		}
	}
	data, _ := json.Marshal(values)
	return data
}

func status(dev *device.Device) { fmt.Println("wireguard_status " + string(metrics(dev))) }

func probe(ctx context.Context, stack *netstack.Net, c config) error {
	ping, err := stack.DialPingAddr(netip.MustParseAddr(c.LocalIP), netip.MustParseAddr(c.PeerIP))
	if err != nil {
		return errors.New("tunnel ping open failed")
	}
	defer ping.Close()
	stopCancel := context.AfterFunc(ctx, func() { ping.Close() })
	defer stopCancel()
	ping.SetDeadline(time.Now().Add(12 * time.Second))
	message := icmp.Message{Type: ipv4.ICMPTypeEcho, Code: 0, Body: &icmp.Echo{Seq: 1, Data: []byte("wgtw")}}
	packet, err := message.Marshal(nil)
	if err != nil {
		return errors.New("ping encoding failed")
	}
	if _, err = ping.Write(packet); err != nil {
		return errors.New("tunnel ping send failed")
	}
	buffer := make([]byte, 2048)
	n, err := ping.Read(buffer)
	if err != nil {
		return errors.New("tunnel ping reply deadline")
	}
	reply, err := icmp.ParseMessage(1, buffer[:n])
	if err != nil || reply.Type != ipv4.ICMPTypeEchoReply {
		return errors.New("invalid tunnel ping reply")
	}
	echo, ok := reply.Body.(*icmp.Echo)
	// The netstack owns the ICMP identifier/socket demultiplexing.
	if !ok || echo.Seq != 1 || !bytes.Equal(echo.Data, []byte("wgtw")) {
		return errors.New("tunnel ping bytes mismatch")
	}
	fmt.Println("wireguard_ping_pass")
	client := http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: nil, DialContext: stack.DialContext, DisableKeepAlives: true}}
	request, err := http.NewRequestWithContext(ctx, "GET", "http://"+c.PeerIP+":"+strconv.Itoa(int(c.ProbePort))+"/blob", nil)
	if err != nil {
		return errors.New("tunnel request creation failed")
	}
	response, err := client.Do(request)
	if err != nil {
		return errors.New("tunnel file request failed")
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 65537))
	if err != nil || response.StatusCode != 200 || len(data) != 65536 {
		return errors.New("tunnel file bounds mismatch")
	}
	expected := make([]byte, 65536)
	for i := range expected {
		expected[i] = byte((i*17 + 11) & 255)
	}
	if sha256.Sum256(data) != sha256.Sum256(expected) {
		return errors.New("tunnel file hash mismatch")
	}
	fmt.Println("wireguard_file_pass bytes=65536 sha256=" + fmt.Sprintf("%x", sha256.Sum256(data)))
	return nil
}

func run() error {
	mode := flag.String("mode", "check", "check or tun")
	path := flag.String("config", "", "protected profile")
	lease := flag.String("lease", "", "owner-controlled lease file for tun")
	leaseOwner := flag.Int("lease-owner", -1, "expected lease UID")
	readyFD := flag.Int("ready-fd", -1, "root-parent readiness pipe")
	statusFD := flag.Int("status-fd", -1, "preverified owner status file")
	flag.Parse()
	if *mode != "check" && *mode != "tun" {
		return errors.New("invalid mode")
	}
	c, ipc, err := load(*path)
	if err != nil {
		return err
	}
	var nic tun.Device
	var stack *netstack.Net
	type ownedRoute struct{ host, physical string }
	ownedBypass := make([]ownedRoute, 0, maxInternetBypass)
	physicalInterface := ""
	if *mode == "check" {
		if c.InternetBypass != nil {
			return errors.New("internet mode requires utun")
		}
		nic, stack, err = netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(c.LocalIP)}, nil, c.MTU)
	} else {
		if os.Geteuid() != 0 || *lease == "" || *leaseOwner < 0 {
			return errors.New("administrator and bounded lease required")
		}
		nic, err = tun.CreateTUN("utun", c.MTU)
	}
	if err != nil {
		return errors.New("WireGuard interface creation failed")
	}
	bind := newLoopbackBind(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), c.EndpointPort))
	dev := device.NewDevice(nic, bind, device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	var statusFile *os.File
	if *mode == "tun" {
		statusFile = os.NewFile(uintptr(*statusFD), "owner-status")
		if *statusFD < 0 || statusFile == nil {
			return errors.New("status descriptor required")
		}
		info, err := statusFile.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || int(info.Sys().(*syscall.Stat_t).Uid) != *leaseOwner {
			return errors.New("protected status descriptor required")
		}
		defer statusFile.Close()
	}
	if dev.IpcSet(ipc) != nil || dev.Up() != nil {
		return errors.New("WireGuard activation failed")
	}
	ipc = ""
	if *mode == "tun" {
		name, err := nic.Name()
		if err != nil || !strings.HasPrefix(name, "utun") {
			return errors.New("invalid tunnel interface name")
		}
		if output, err := exec.Command("/sbin/ifconfig", name, "inet", c.LocalIP, c.PeerIP, "netmask", "255.255.255.255", "mtu", "1120", "up").CombinedOutput(); err != nil {
			_ = output
			return errors.New("narrow interface address setup failed")
		}
		if c.InternetBypass != nil {
			manual, parseErr := manualIPv4Prefixes(c.DirectIPv4)
			if parseErr != nil {
				return parseErr
			}
			physicalInterface, err = installInternetRoutes(name, c.InternetBypass, manual)
			if err != nil {
				return err
			}
		}
		fmt.Println("wireguard_interface_ready " + name)
		if *readyFD < 0 {
			return errors.New("readiness descriptor required")
		}
		ready := os.NewFile(uintptr(*readyFD), "root-ready")
		if json.NewEncoder(ready).Encode(map[string]any{"interface": name, "pid": os.Getpid()}) != nil {
			ready.Close()
			return errors.New("readiness notification failed")
		}
		ready.Close()
	} else {
		fmt.Println("wireguard_ready isolated_netstack")
	}
	defer func() {
		for _, route := range ownedBypass {
			if err := removeInternetBypass(route.host, route.physical); err != nil {
				fmt.Fprintln(os.Stderr, "wireguard_cleanup_failed: "+err.Error())
			}
		}
	}()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	commands := make(chan string, 1)
	if *mode == "check" {
		go func() {
			scanner := bufio.NewScanner(os.Stdin)
			scanner.Buffer(make([]byte, 256), 256)
			for scanner.Scan() {
				select {
				case commands <- scanner.Text():
				case <-ctx.Done():
					return
				}
			}
			cancel()
		}()
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	lastSequence := int64(-1)
	lastRouteSequence := int64(-1)
	lastLease := time.Now()
	var routeAckSequence int64 = -1
	routeAckHost := ""
	for {
		select {
		case <-ctx.Done():
			fmt.Println("wireguard_closed")
			return nil
		case command := <-commands:
			switch command {
			case "probe":
				if err := probe(ctx, stack, c); err != nil {
					return err
				}
				status(dev)
			case "status":
				status(dev)
			case "stop":
				fmt.Println("wireguard_closed")
				return nil
			default:
				if !strings.HasPrefix(command, "bypass ") || *mode != "tun" || c.InternetBypass == nil {
					return errors.New("invalid bypass command")
				}
				host := strings.TrimSpace(strings.TrimPrefix(command, "bypass "))
				owned, err := installInternetBypass(host, physicalInterface)
				if err != nil {
					return err
				}
				if owned {
					ownedBypass = append(ownedBypass, ownedRoute{host, physicalInterface})
				}
				routeAckSequence++
				routeAckHost = host
			}
		case <-ticker.C:
			if *mode != "tun" {
				continue
			}
			if _, err := statusFile.Seek(0, 0); err != nil {
				return errors.New("status seek failed")
			}
			if statusFile.Truncate(0) != nil {
				return errors.New("status truncate failed")
			}
			statusData := map[string]any{}
			if json.Unmarshal(metrics(dev), &statusData) != nil {
				return errors.New("status encoding failed")
			}
			if routeAckSequence >= 0 {
				statusData["route_ack_sequence"] = routeAckSequence
				statusData["route_ack_host"] = routeAckHost
			}
			encodedStatus, err := json.Marshal(statusData)
			if err != nil {
				return errors.New("status encoding failed")
			}
			if _, err := statusFile.Write(append(encodedStatus, '\n')); err != nil {
				return errors.New("status write failed")
			}
			data, err := protected(*lease, 512, *leaseOwner)
			if err != nil {
				return errors.New("interface lease unavailable")
			}
			var value struct {
				Sequence int64 `json:"sequence"`
				Stop     bool  `json:"stop"`
			}
			if json.Unmarshal(data, &value) != nil || value.Stop {
				fmt.Println("wireguard_closed")
				return nil
			}
			var route struct {
				Sequence int64  `json:"route_sequence"`
				Host     string `json:"route_host"`
			}
			if json.Unmarshal(data, &route) == nil && route.Host != "" && route.Sequence > lastRouteSequence {
				if route.Sequence <= lastRouteSequence+1 || lastRouteSequence < 0 {
					owned, err := installInternetBypass(route.Host, physicalInterface)
					if err != nil {
						return err
					}
					if owned {
						if len(ownedBypass) == cap(ownedBypass) {
							return errors.New("route exception budget exceeded")
						}
						ownedBypass = append(ownedBypass, ownedRoute{route.Host, physicalInterface})
					}
					lastRouteSequence = route.Sequence
					routeAckSequence = route.Sequence
					routeAckHost = route.Host
				} else {
					return errors.New("route request sequence gap")
				}
			}
			if value.Sequence > lastSequence {
				lastSequence = value.Sequence
				lastLease = time.Now()
			}
			if time.Since(lastLease) > 35*time.Second {
				return errors.New("interface lease expired")
			}
		}
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "wireguard_failed: "+err.Error())
		os.Exit(1)
	}
}
