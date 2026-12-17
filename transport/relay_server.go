package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/stun"
	"github.com/sagernet/sing/common"
)

type relayServer struct {
	port       uint16
	sockets    sockets
	privateKey key.DiscoPrivate
	publicKey  key.DiscoPublic
	static     []netip.AddrPort
	stun       stunClient
	samples    chan networkSample
	access     sync.Mutex
	disabled   bool
	addresses  []netip.AddrPort
	serial     uint64
	byVNI      map[uint32]*allocation
	byClients  map[[2]key.DiscoPublic]*allocation
	wait       sync.WaitGroup
}

type allocation struct {
	endpoint relayEndpoint
	sides    [2]participant
	expires  time.Time
}

type participant struct {
	shared     key.Shared
	generation uint32
	challenge  [32]byte
	pending    netip.AddrPort
	bound      netip.AddrPort
	lastPacket time.Time
}

func newRelayServer(port uint16, static []netip.AddrPort) *relayServer {
	privateKey := key.NewDisco()
	return &relayServer{
		port:       port,
		privateKey: privateKey,
		publicKey:  privateKey.Public(),
		static:     static,
		stun:       newSTUNClient(),
		byVNI:      make(map[uint32]*allocation),
		byClients:  make(map[[2]key.DiscoPublic]*allocation),
	}
}

func (r *relayServer) resume(ctx context.Context, env Environment) error {
	sockets, err := env.listenPair(ctx, r.port)
	if err != nil {
		return err
	}
	r.port = sockets.port()
	r.sockets = sockets
	r.samples = make(chan networkSample, 1)
	r.setAddresses(nil)
	r.expire(time.Now())
	for _, socket := range sockets {
		if socket.conn != nil {
			r.wait.Go(func() {
				if err := r.read(socket.conn); ctx.Err() == nil {
					env.Logger.Warn("receive UDP relay: ", err)
				}
			})
		}
	}
	r.wait.Go(func() { r.run(ctx) })
	return nil
}

func (r *relayServer) observe(sample networkSample) {
	select {
	case <-r.samples:
	default:
	}
	r.samples <- sample
}

func (r *relayServer) run(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			r.expire(now)
		case sample := <-r.samples:
			addresses := r.sockets.endpoints(sample.local)
			probeCtx, cancel := context.WithTimeout(ctx, time.Second)
			for _, server := range sample.servers {
				if !server.IsValid() {
					continue
				}
				if result := r.stun.probe(probeCtx, r.sockets, server); result.mapped.IsValid() {
					addresses = append(addresses, result.mapped)
				}
			}
			cancel()
			r.setAddresses(addresses)
		}
	}
}

func (r *relayServer) suspend() {
	r.sockets.close()
	r.wait.Wait()
}

func (r *relayServer) setAddresses(addresses []netip.AddrPort) {
	r.access.Lock()
	r.addresses = common.Uniq(append(addresses, r.static...))
	r.access.Unlock()
}

func (r *relayServer) allocate(clients [2]key.DiscoPublic, now time.Time) (relayEndpoint, bool) {
	r.access.Lock()
	defer r.access.Unlock()
	if r.disabled || len(r.addresses) == 0 {
		return relayEndpoint{}, false
	}
	if bytes.Compare(clients[0][:], clients[1][:]) > 0 {
		clients[0], clients[1] = clients[1], clients[0]
	}
	if lease := r.byClients[clients]; lease != nil {
		if now.Before(lease.expires) {
			lease.endpoint.addresses = r.addresses
			return lease.endpoint, true
		}
		delete(r.byVNI, lease.endpoint.vni)
	}
	lease := new(allocation)
	for index, public := range clients {
		shared, err := r.privateKey.Shared(public)
		if err != nil {
			return relayEndpoint{}, false
		}
		lease.sides[index].shared = shared
	}
	var vni uint32
	for vni == 0 || r.byVNI[vni] != nil {
		vni = newGeneration() & 0xffffff
	}
	r.serial++
	lease.endpoint = relayEndpoint{
		server: r.publicKey, clients: clients, serial: r.serial, vni: vni,
		bindLifetime: 15 * time.Second, idleLifetime: time.Minute, addresses: r.addresses,
	}
	lease.expires = now.Add(lease.endpoint.bindLifetime)
	r.byClients[clients] = lease
	r.byVNI[vni] = lease
	return lease.endpoint, true
}

func (r *relayServer) setDisabled(disabled bool) {
	r.access.Lock()
	if disabled && !r.disabled {
		clear(r.byVNI)
		clear(r.byClients)
	}
	r.disabled = disabled
	r.access.Unlock()
}

func (r *relayServer) expire(now time.Time) {
	r.access.Lock()
	defer r.access.Unlock()
	for id, lease := range r.byVNI {
		if now.After(lease.expires) {
			delete(r.byVNI, id)
			delete(r.byClients, lease.endpoint.clients)
		}
	}
}

func (r *relayServer) read(socket udpConn) error {
	slab := make([]byte, 65535)
	for {
		size, src, err := socket.ReadFromUDPAddrPort(slab)
		if err != nil {
			return err
		}
		source := netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		packet := slab[:size]
		if stun.Is(packet) {
			r.stun.receive(source, packet)
			continue
		}
		header, ok := parseGeneve(packet)
		if !ok {
			continue
		}
		now := time.Now()
		r.access.Lock()
		lease := r.byVNI[header.vni]
		if lease == nil || now.After(lease.expires) {
			r.access.Unlock()
			continue
		}
		var target netip.AddrPort
		if header.control {
			packet = lease.handshake(source, packet[geneveSize:], now)
			target = source
		} else {
			target = lease.target(source, now)
		}
		r.access.Unlock()
		if target.IsValid() && len(packet) != 0 {
			r.sockets.write(packet, target)
		}
	}
}

func (a *allocation) handshake(source netip.AddrPort, packet []byte, now time.Time) []byte {
	disco := key.DiscoPublic(packet[len(discoMagic):])
	var index int
	switch disco {
	case a.endpoint.clients[0]:
	case a.endpoint.clients[1]:
		index = 1
	default:
		return nil
	}
	client := &a.sides[index]
	other := &a.sides[1-index]
	payload, ok := client.shared.Open(packet[discoHeader:])
	if !ok || len(payload) < 74 || binary.BigEndian.Uint32(payload[2:]) != a.endpoint.vni || key.DiscoPublic(payload[10:]) != a.endpoint.clients[1-index] {
		return nil
	}
	generation := binary.BigEndian.Uint32(payload[6:])
	if generation == 0 {
		return nil
	}
	switch payload[0] {
	case discoBind:
		if generation != client.generation {
			client.pending = source
			client.generation = generation
			rand.Read(client.challenge[:])
		}
		if client.pending != source {
			return nil
		}
		payload[0] = discoChallenge
		copy(payload[42:], client.challenge[:])
		return encodeGeneve(sealDisco(a.endpoint.server, client.shared, payload), 0, a.endpoint.vni, protocolDisco, true)
	case discoAnswer:
		if generation == client.generation && client.pending == source && client.challenge == [32]byte(payload[42:]) {
			client.bound = source
			client.pending = netip.AddrPort{}
			if other.bound.IsValid() {
				client.lastPacket, other.lastPacket = now, now
				a.expires = now.Add(a.endpoint.idleLifetime)
			}
		}
	}
	return nil
}

func (a *allocation) target(source netip.AddrPort, now time.Time) netip.AddrPort {
	for i := range a.sides {
		side := &a.sides[i]
		other := &a.sides[1-i]
		if side.bound == source && other.bound.IsValid() {
			side.lastPacket = now
			a.expires = other.lastPacket.Add(a.endpoint.idleLifetime)
			return other.bound
		}
	}
	return netip.AddrPort{}
}
