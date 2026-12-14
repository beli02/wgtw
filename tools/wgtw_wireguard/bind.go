package main

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/conn"
)

// This adapter changes socket placement only. WireGuard-Go owns all protocol,
// cookie, identity, key, replay, rekey and packet processing.
type loopbackBind struct {
	mu       sync.Mutex
	udp      *net.UDPConn
	peer     netip.AddrPort
	parser   conn.Bind
	rejected atomic.Uint64
}

func newLoopbackBind(peer netip.AddrPort) *loopbackBind {
	return &loopbackBind{peer: peer, parser: conn.NewStdNetBind()}
}

func (b *loopbackBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.udp != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	u, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)))
	if err != nil {
		return nil, 0, err
	}
	b.udp = u
	receive := func(packets [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
		if len(packets) < 1 || len(sizes) < 1 || len(endpoints) < 1 {
			return 0, errors.New("receive buffers missing")
		}
		for {
			n, from, err := u.ReadFromUDPAddrPort(packets[0])
			if err != nil {
				return 0, err
			}
			if from != b.peer || n == 0 || n > 1178 {
				b.rejected.Add(1)
				continue
			}
			// Reuse the official endpoint's cookie/address representation; each
			// receive gets independent mutable source-cache ownership.
			ep, err := b.parser.ParseEndpoint(from.String())
			if err != nil {
				return 0, err
			}
			sizes[0], endpoints[0] = n, ep
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{receive}, uint16(u.LocalAddr().(*net.UDPAddr).Port), nil
}

func (b *loopbackBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.udp == nil {
		return nil
	}
	err := b.udp.Close()
	b.udp = nil
	return err
}

func (b *loopbackBind) SetMark(mark uint32) error {
	if mark != 0 {
		return errors.New("marks unsupported on the fixed localhost socket")
	}
	return nil
}

func (b *loopbackBind) Send(packets [][]byte, endpoint conn.Endpoint) error {
	if len(packets) > 1 || endpoint == nil || endpoint.DstToString() != b.peer.String() {
		return errors.New("fixed endpoint required")
	}
	b.mu.Lock()
	u := b.udp
	b.mu.Unlock()
	if u == nil {
		return net.ErrClosed
	}
	for _, packet := range packets {
		if len(packet) == 0 || len(packet) > 1178 {
			return errors.New("packet exceeds transport cap")
		}
		if n, err := u.WriteToUDPAddrPort(packet, b.peer); err != nil {
			return err
		} else if n != len(packet) {
			return errors.New("short UDP send")
		}
	}
	return nil
}

func (b *loopbackBind) ParseEndpoint(value string) (conn.Endpoint, error) {
	ep, err := netip.ParseAddrPort(value)
	if err != nil || ep != b.peer {
		return nil, errors.New("fixed numeric localhost endpoint required")
	}
	return b.parser.ParseEndpoint(value)
}

func (b *loopbackBind) BatchSize() int { return 1 }
