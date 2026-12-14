package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func udpPeer(t *testing.T) *net.UDPConn {
	t.Helper()
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal("loopback fixture bind failed")
	}
	t.Cleanup(func() { u.Close() })
	return u
}

func TestFixedBind(t *testing.T) {
	peer, unknown := udpPeer(t), udpPeer(t)
	b := newLoopbackBind(peer.LocalAddr().(*net.UDPAddr).AddrPort())
	functions, port, err := b.Open(0)
	if err != nil || len(functions) != 1 {
		t.Fatal("adapter open failed")
	}
	defer b.Close()
	target := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	unknown.WriteToUDPAddrPort([]byte{9}, target)
	peer.WriteToUDPAddrPort(make([]byte, 1179), target)
	peer.WriteToUDPAddrPort([]byte{1, 2, 3}, target)
	result := make(chan error, 1)
	go func() {
		packets := [][]byte{make([]byte, 2048)}
		sizes := []int{0}
		eps := make([]conn.Endpoint, 1)
		n, e := functions[0](packets, sizes, eps)
		if e == nil && (n != 1 || sizes[0] != 3 || string(packets[0][:3]) != string([]byte{1, 2, 3}) || eps[0].DstToString() != peer.LocalAddr().String()) {
			e = errors.New("receive bytes/source mismatch")
		}
		result <- e
	}()
	select {
	case err := <-result:
		if err != nil {
			t.Fatal("filtered receive failed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("receive deadline")
	}
	if b.rejected.Load() != 2 {
		t.Fatal("wrong source/cap not rejected")
	}
	ep, err := b.ParseEndpoint(peer.LocalAddr().String())
	if err != nil {
		t.Fatal("peer parse failed")
	}
	if b.Send([][]byte{{4, 5, 6}}, ep) != nil {
		t.Fatal("send failed")
	}
	peer.SetReadDeadline(time.Now().Add(time.Second))
	data := make([]byte, 8)
	n, from, err := peer.ReadFromUDP(data)
	if err != nil || n != 3 || data[0] != 4 || from.Port != int(port) || !from.IP.IsLoopback() {
		t.Fatal("send source/bytes mismatch")
	}
	if _, err = b.ParseEndpoint("203.0.113.1:1234"); err == nil {
		t.Fatal("external endpoint admitted")
	}
	if b.Send([][]byte{make([]byte, 1179)}, ep) == nil {
		t.Fatal("oversize send admitted")
	}
	go func() {
		_, e := functions[0]([][]byte{make([]byte, 2048)}, make([]int, 1), make([]conn.Endpoint, 1))
		result <- e
	}()
	b.Close()
	select {
	case err := <-result:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal("receive not cancelled")
		}
	case <-time.After(time.Second):
		t.Fatal("close did not cancel receive")
	}
}

func TestProtectedInput(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "input")
	os.WriteFile(path, []byte("ok"), 0600)
	if _, err := protected(path, 8, os.Geteuid()); err != nil {
		t.Fatal("owner file rejected")
	}
	os.Chmod(path, 0644)
	if _, err := protected(path, 8, os.Geteuid()); err == nil {
		t.Fatal("exposed file admitted")
	}
	os.Chmod(path, 0600)
	link := filepath.Join(dir, "link")
	os.Symlink(path, link)
	if _, err := protected(link, 8, os.Geteuid()); err == nil {
		t.Fatal("symlink admitted")
	}
	if _, err := protected(path, 1, os.Geteuid()); err == nil {
		t.Fatal("file cap bypassed")
	}
}

func TestStandardWireGuardPair(t *testing.T) {
	aSock, bSock := udpPeer(t), udpPeer(t)
	aPort, bPort := uint16(aSock.LocalAddr().(*net.UDPAddr).Port), uint16(bSock.LocalAddr().(*net.UDPAddr).Port)
	aSock.Close()
	bSock.Close()
	aKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("test key generation failed")
	}
	bKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("test key generation failed")
	}
	dir := t.TempDir()
	makeProfile := func(name, local, peer string, port, destination uint16, key *ecdh.PrivateKey, peerKey []byte) config {
		secret := filepath.Join(dir, name+".key")
		os.WriteFile(secret, []byte(base64.StdEncoding.EncodeToString(key.Bytes())), 0600)
		c := config{PrivateKeyFile: secret, PeerPublicKey: base64.StdEncoding.EncodeToString(peerKey), LocalIP: local, PeerIP: peer, ListenPort: port, EndpointPort: destination, ProbePort: 7081, MTU: 1120}
		encoded, _ := json.Marshal(c)
		path := filepath.Join(dir, name+".json")
		os.WriteFile(path, encoded, 0600)
		loaded, _, e := load(path)
		if e != nil {
			t.Fatal("valid test profile rejected")
		}
		return loaded
	}
	a := makeProfile("a", "10.203.250.2", "10.203.250.1", aPort, bPort, aKey, bKey.PublicKey().Bytes())
	b := makeProfile("b", "10.203.250.1", "10.203.250.2", bPort, aPort, bKey, aKey.PublicKey().Bytes())
	create := func(name string, c config) (*device.Device, *netstack.Net) {
		nic, stack, e := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(c.LocalIP)}, nil, 1120)
		if e != nil {
			t.Fatal("test netstack failed")
		}
		_, ipc, e := load(filepath.Join(dir, name+".json"))
		if e != nil {
			t.Fatal("profile load failed")
		}
		dev := device.NewDevice(nic, newLoopbackBind(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), c.EndpointPort)), device.NewLogger(device.LogLevelSilent, ""))
		if dev.IpcSet(ipc) != nil || dev.Up() != nil {
			t.Fatal("standard engine activation failed")
		}
		t.Cleanup(dev.Close)
		return dev, stack
	}
	_, server := create("b", b)
	_, client := create("a", a)
	listener, err := server.ListenTCP(&net.TCPAddr{IP: net.ParseIP(b.LocalIP), Port: 7081})
	if err != nil {
		t.Fatal("tunnel server failed")
	}
	httpServer := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data := make([]byte, 65536)
		for i := range data {
			data[i] = byte((i*17 + 11) & 255)
		}
		w.Write(data)
	})}
	go httpServer.Serve(listener)
	defer httpServer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if probe(ctx, client, a) != nil {
		t.Fatal("actual WireGuard ping/file interoperability failed")
	}
	if probe(ctx, client, a) != nil {
		t.Fatal("repeated WireGuard ping/file interoperability failed")
	}
}
