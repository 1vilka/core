package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	awgconn "github.com/amnezia-vpn/amneziawg-go/conn"
	awg "github.com/amnezia-vpn/amneziawg-go/device"
	awgtun "github.com/amnezia-vpn/amneziawg-go/tun"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	xray "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/wireguard"
	"github.com/xtls/xray-core/transport/internet"
	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/1vilka/core/amnezia"
)

const (
	amneziaDial  = 10 * time.Second
	amneziaStall = 12 * time.Second // на любые данные сервер отвечает не позже чем через 10 секунд, хотя бы пустым пакетом
	// Два устройства с одним ключом мешают друг другу: сервер отвечает последнему. Поэтому ядро для замеров отпускает
	// подключение сразу, иначе оно спорило бы с туннелем.
	lingerIdle   = 500 * time.Millisecond
	lingerTunnel = 3 * time.Minute
)

var amneziaDNS = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}

// amneziaOut — выход через сервер AmneziaWG. В Xray его нет: сетевой стек берём оттуда, а шифрование и маскировку — из
// движка Amnezia. Подключение поднимается с первым соединением и закрывается, когда долго не нужно.
type amneziaOut struct {
	tag      string
	config   *amnezia.Config
	instance *xray.Instance
	linger   time.Duration
	up, down stats.Counter
	ctx      context.Context
	cancel   context.CancelFunc

	mu    sync.Mutex
	live  *amneziaDevice
	users int
}

func newAmneziaOut(instance *xray.Instance, tag string, config *amnezia.Config, linger time.Duration) (*amneziaOut, error) {
	a := &amneziaOut{tag: tag, config: config, instance: instance, linger: linger}
	a.ctx, a.cancel = context.WithCancel(instance.Ctx)
	var err error
	if a.up, err = instance.Stats.GetOrRegisterCounter("outbound>>>" + tag + ">>>traffic>>>uplink"); err != nil {
		return nil, err
	}
	if a.down, err = instance.Stats.GetOrRegisterCounter("outbound>>>" + tag + ">>>traffic>>>downlink"); err != nil {
		return nil, err
	}
	// Настройки проверяет движок, сеть для этого не нужна
	trial, err := a.build(netip.MustParseAddrPort("127.0.0.1:1"))
	if err != nil {
		return nil, err
	}
	trial.device.Close()
	return a, nil
}

type amneziaDevice struct {
	device *awg.Device
	net    *wireguard.Net
	bind   *amneziaBind
}

func (a *amneziaOut) build(endpoint netip.AddrPort) (*amneziaDevice, error) {
	dns := a.config.DNS
	if len(dns) == 0 {
		dns = amneziaDNS
	}
	inner, network, err := wireguard.CreateNetTUN(a.ctx, a.config.Addresses, dns, a.config.MTU, nil)
	if err != nil {
		return nil, err
	}
	bind := &amneziaBind{out: a, endpoint: endpoint}
	quiet := &awg.Logger{Verbosef: awg.DiscardLogf, Errorf: awg.DiscardLogf}
	device := awg.NewDevice(&amneziaTun{Device: inner, events: make(chan awgtun.Event)}, bind, quiet)
	if err := device.IpcSet(a.config.Device(endpoint)); err != nil {
		device.Close()
		return nil, err
	}
	return &amneziaDevice{device: device, net: network, bind: bind}, nil
}

func (a *amneziaOut) acquire() (*amneziaDevice, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.live == nil {
		endpoint, err := a.resolve(false)
		if err != nil {
			return nil, err
		}
		live, err := a.build(endpoint)
		if err != nil {
			return nil, err
		}
		if err := live.device.Up(); err != nil {
			live.device.Close()
			return nil, err
		}
		a.live = live
		go a.guard(live)
	}
	if a.ctx.Err() != nil {
		a.drop()
		return nil, a.ctx.Err()
	}
	a.users++
	return a.live, nil
}

func (a *amneziaOut) release() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.users--; a.users > 0 || a.live == nil {
		return
	}
	live := a.live
	time.AfterFunc(a.linger, func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.users == 0 && a.live == live {
			a.drop()
		}
	})
}

// drop вызывается под a.mu.
func (a *amneziaOut) drop() {
	if a.live != nil {
		a.live.device.Close()
		a.live = nil
	}
}

// guard следит за связью: после смены сети прежний сокет может остаться привязанным к адаптеру, которого уже нет.
func (a *amneziaOut) guard(live *amneziaDevice) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-live.device.Wait():
			return
		case <-ticker.C:
			if live.bind.stalled() {
				a.rebind(live, true)
			}
		}
	}
}

// Rebind открывает сокет заново: сеть компьютера сменилась.
func (a *amneziaOut) Rebind() {
	a.mu.Lock()
	live := a.live
	a.mu.Unlock()
	if live != nil {
		a.rebind(live, false)
	}
}

func (a *amneziaOut) rebind(live *amneziaDevice, fresh bool) {
	if fresh { // у домашнего сервера адрес мог смениться
		if endpoint, err := a.resolve(true); err == nil && live.bind.move(endpoint) {
			live.device.IpcSet("public_key=" + a.config.PublicKey + "\nendpoint=" + endpoint.String() + "\n")
		}
	}
	live.bind.forget()
	if live.device.BindUpdate() != nil {
		return // сети пока нет, guard повторит
	}
	var key awg.NoisePublicKey
	if key.FromHex(a.config.PublicKey) == nil {
		if peer := live.device.LookupPeer(key); peer != nil {
			peer.SendKeepalive() // чтобы сервер узнал новый адрес, даже если программам сейчас сказать нечего
		}
	}
}

// Адреса серверов общие для всех ядер: туннель не может узнать адрес сервера через сам этот сервер, поэтому берёт
// найденный до включения.
var (
	knownMu    sync.Mutex
	knownHosts = map[string]knownHost{}
)

type knownHost struct {
	address netip.Addr
	at      time.Time
}

func (a *amneziaOut) resolve(fresh bool) (netip.AddrPort, error) {
	host, port := a.config.Host, uint16(a.config.Port)
	if address, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(address, port), nil
	}
	knownMu.Lock()
	known, ok := knownHosts[host]
	knownMu.Unlock()
	if ok && !fresh && time.Since(known.at) < time.Hour {
		return netip.AddrPortFrom(known.address, port), nil
	}
	ctx, cancel := context.WithTimeout(a.ctx, 3*time.Second)
	defer cancel()
	found, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if len(found) == 0 && ctx.Err() == nil {
		found, err = net.DefaultResolver.LookupNetIP(ctx, "ip6", host)
	}
	if len(found) == 0 {
		if ok {
			return netip.AddrPortFrom(known.address, port), nil
		}
		return netip.AddrPort{}, err
	}
	address := found[0].Unmap()
	knownMu.Lock()
	knownHosts[host] = knownHost{address, time.Now()}
	knownMu.Unlock()
	return netip.AddrPortFrom(address, port), nil
}

func (a *amneziaOut) Dispatch(ctx context.Context, link *buf.Link) {
	reader, writer := link.Reader, link.Writer
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(a.ctx, cancel)
	defer stop()
	if err := a.process(ctx, link); err != nil {
		common.Interrupt(writer)
	} else {
		common.Close(writer)
	}
	common.Interrupt(reader)
}

func (a *amneziaOut) process(ctx context.Context, link *buf.Link) error {
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		return errors.New("неизвестно, куда соединяться")
	}
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("неизвестно, куда соединяться")
	}
	ob.Name, ob.CanSpliceCopy = "amnezia", 3
	target := ob.Target

	live, err := a.acquire()
	if err != nil {
		return err
	}
	defer a.release()
	dialCtx, stopDial := context.WithTimeout(ctx, amneziaDial)
	conn, err := live.net.DialContext(dialCtx, target.Network.SystemString(), target.NetAddr())
	stopDial()
	if err != nil {
		return err
	}
	defer conn.Close()

	in, out := link.Reader, link.Writer
	var reader buf.Reader
	var writer buf.Writer
	if target.Network == xnet.Network_UDP {
		// Программа обращалась к IP, а мы — к имени, которое узнали из пакета: в ответах ей нужен прежний адрес
		if original := ob.OriginalTarget.Address; original != nil && original != target.Address {
			in = &buf.EndpointOverrideReader{Reader: in, Dest: target.Address, OriginalDest: original}
			out = &buf.EndpointOverrideWriter{Writer: out, Dest: target.Address, OriginalDest: original}
		}
		packets, ok := conn.(*xnet.PacketConnWrapper)
		if !ok {
			return errors.New("неожиданное соединение UDP")
		}
		client := &wireguard.UDPConnClient{PacketConn: packets.PacketConn, Dest: packets.RemoteAddr().(*net.UDPAddr)}
		reader, writer = client, client
	} else {
		reader, writer = buf.NewReader(conn), buf.NewWriter(conn)
	}

	timeouts := a.instance.Policy.ForLevel(0).Timeouts
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := signal.CancelAfterInactivity(ctx, cancel, timeouts.ConnectionIdle)
	upload := func() error {
		defer timer.SetTimeout(timeouts.DownlinkOnly)
		return buf.Copy(in, writer, buf.UpdateActivity(timer))
	}
	download := func() error {
		defer timer.SetTimeout(timeouts.UplinkOnly)
		return buf.Copy(reader, out, buf.UpdateActivity(timer))
	}
	return task.Run(ctx, upload, task.OnSuccess(download, task.Close(out)))
}

func (a *amneziaOut) Tag() string  { return a.tag }
func (a *amneziaOut) Start() error { return nil }
func (a *amneziaOut) Close() error {
	a.cancel()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.drop()
	return nil
}
func (a *amneziaOut) SenderSettings() *serial.TypedMessage { return nil }
func (a *amneziaOut) ProxySettings() *serial.TypedMessage  { return nil }

// amneziaTun — стек Xray в том виде, какой ждёт движок. События не передаём: подключение включаем сами, когда оно настроено.
type amneziaTun struct {
	wgtun.Device
	events chan awgtun.Event
	once   sync.Once
}

func (t *amneziaTun) Events() <-chan awgtun.Event { return t.events }
func (t *amneziaTun) Close() error {
	t.once.Do(func() { close(t.events) })
	return t.Device.Close()
}

// amneziaBind отправляет пакеты через сокеты Xray: они привязаны к настоящему адаптеру и не попадают в наш же туннель.
type amneziaBind struct {
	out *amneziaOut

	mu         sync.Mutex
	endpoint   netip.AddrPort
	conn       net.PacketConn
	unanswered time.Time // когда ушли первые данные, на которые ещё нет ответа
	sent       time.Time
}

func (b *amneziaBind) Open(uint16) ([]awgconn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn != nil {
		return nil, 0, awgconn.ErrBindAlreadyOpen
	}
	raw, err := internet.DialSystem(b.out.ctx, xnet.DestinationFromAddr(net.UDPAddrFromAddrPort(b.endpoint)), nil)
	if err != nil {
		return nil, 0, err
	}
	conn, _ := internet.PacketConnFromConn(raw)
	b.conn = conn
	return []awgconn.ReceiveFunc{func(packets [][]byte, sizes []int, from []awgconn.Endpoint) (int, error) {
		return b.receive(conn, packets[0], sizes, from)
	}}, 0, nil
}

func (b *amneziaBind) receive(conn net.PacketConn, packet []byte, sizes []int, from []awgconn.Endpoint) (int, error) {
	for {
		n, address, err := conn.ReadFrom(packet)
		if err != nil {
			b.mu.Lock()
			current := b.conn == conn
			b.mu.Unlock()
			if !current || errors.Is(err, net.ErrClosed) {
				return 0, net.ErrClosed
			}
			time.Sleep(50 * time.Millisecond) // Windows сообщает так, что порт на сервере закрыт: это ещё не конец
			continue
		}
		source, ok := address.(*net.UDPAddr)
		if !ok {
			continue
		}
		b.out.down.Add(int64(n))
		b.forget()
		sizes[0] = n
		from[0] = amneziaEndpoint(netip.AddrPortFrom(source.AddrPort().Addr().Unmap(), uint16(source.Port)))
		return 1, nil
	}
}

func (b *amneziaBind) Send(packets [][]byte, to awgconn.Endpoint) error {
	b.mu.Lock()
	conn := b.conn
	b.mu.Unlock()
	if conn == nil {
		return net.ErrClosed
	}
	address := net.UDPAddrFromAddrPort(netip.AddrPort(to.(amneziaEndpoint)))
	for _, packet := range packets {
		if !b.keepalive(packet) {
			b.mu.Lock()
			b.sent = time.Now()
			if b.unanswered.IsZero() {
				b.unanswered = b.sent
			}
			b.mu.Unlock()
		}
		if _, err := conn.WriteTo(packet, address); err != nil {
			return err
		}
		b.out.up.Add(int64(len(packet)))
	}
	return nil
}

// keepalive — пустой пакет, на него сервер не отвечает.
func (b *amneziaBind) keepalive(packet []byte) bool {
	return len(packet) == awg.MessageKeepaliveSize+b.out.config.Padding()
}

func (b *amneziaBind) forget() {
	b.mu.Lock()
	b.unanswered = time.Time{}
	b.mu.Unlock()
}

// stalled — данные уходят, а ответа давно нет.
func (b *amneziaBind) stalled() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return !b.unanswered.IsZero() && time.Since(b.unanswered) > amneziaStall && b.sent.Sub(b.unanswered) > amneziaStall/2
}

func (b *amneziaBind) move(endpoint netip.AddrPort) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	changed := b.endpoint != endpoint
	b.endpoint = endpoint
	return changed
}

func (b *amneziaBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn == nil {
		return nil
	}
	conn := b.conn
	b.conn = nil
	return conn.Close()
}

func (b *amneziaBind) ParseEndpoint(text string) (awgconn.Endpoint, error) {
	address, err := netip.ParseAddrPort(text)
	return amneziaEndpoint(address), err
}

func (b *amneziaBind) SetMark(uint32) error { return nil }
func (b *amneziaBind) BatchSize() int       { return 1 }

type amneziaEndpoint netip.AddrPort

func (e amneziaEndpoint) ClearSrc()           {}
func (e amneziaEndpoint) SrcToString() string { return "" }
func (e amneziaEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (e amneziaEndpoint) DstToString() string { return netip.AddrPort(e).String() }
func (e amneziaEndpoint) DstIP() netip.Addr   { return netip.AddrPort(e).Addr() }
func (e amneziaEndpoint) DstToBytes() []byte {
	data, _ := netip.AddrPort(e).MarshalBinary()
	return data
}
