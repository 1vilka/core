package core

import (
	"context"
	stdtls "crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/anytls/sing-anytls"
	"github.com/sagernet/sing-quic/tuic"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	singtls "github.com/sagernet/sing/common/tls"
	"github.com/sagernet/sing/common/uot"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	xray "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"

	"github.com/1vilka/core/proxy"
)

const singDial = 10 * time.Second

// singOut — выход TUIC или AnyTLS. Сами протоколы — из библиотек sing, сокеты и TLS — от Xray: они привязаны к настоящему
// адаптеру и не попадают в наш же туннель. Подключение к серверу общее для многих соединений и закрывается, когда долго не нужно.
type singOut struct {
	tag      string
	link     *proxy.Link
	tls      *tls.Config
	instance *xray.Instance
	linger   time.Duration
	up, down stats.Counter
	ctx      context.Context
	cancel   context.CancelFunc

	mu    sync.Mutex
	live  singClient
	users int
}

type singClient interface {
	dialTCP(ctx context.Context, target M.Socksaddr) (net.Conn, error)
	dialUDP(ctx context.Context, target M.Socksaddr) (net.PacketConn, error)
	close()
}

func newSingOut(instance *xray.Instance, tag string, link *proxy.Link, linger time.Duration) (*singOut, error) {
	s := &singOut{tag: tag, link: link, instance: instance, linger: linger}
	var err error
	if s.tls, err = tlsConfig(link); err != nil {
		return nil, err
	}
	s.ctx, s.cancel = context.WithCancel(instance.Ctx)
	if s.up, err = instance.Stats.GetOrRegisterCounter("outbound>>>" + tag + ">>>traffic>>>uplink"); err != nil {
		return nil, err
	}
	if s.down, err = instance.Stats.GetOrRegisterCounter("outbound>>>" + tag + ">>>traffic>>>downlink"); err != nil {
		return nil, err
	}
	return s, nil
}

// tlsConfig собирает и проверяет настройки TLS так же, как для протоколов самого Xray.
func tlsConfig(link *proxy.Link) (*tls.Config, error) {
	settings := streamSettings(&link.Link)["tlsSettings"].(object)
	if link.Protocol == proxy.TUIC && link.Params["alpn"] == "" {
		settings["alpn"] = []string{"h3"}
	}
	var parsed conf.TLSConfig
	if err := json.Unmarshal(marshal(settings), &parsed); err != nil {
		return nil, err
	}
	built, err := parsed.Build()
	if err != nil {
		return nil, err
	}
	return built.(*tls.Config), nil
}

func (s *singOut) acquire() (singClient, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil {
		return nil, s.ctx.Err()
	}
	if s.live == nil {
		var err error
		if s.link.Protocol == proxy.TUIC {
			s.live, err = s.newTUIC()
		} else {
			s.live, err = s.newAnyTLS()
		}
		if err != nil {
			s.live = nil
			return nil, err
		}
	}
	s.users++
	return s.live, nil
}

func (s *singOut) release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.users--; s.users > 0 || s.live == nil {
		return
	}
	live := s.live
	time.AfterFunc(s.linger, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.users == 0 && s.live == live {
			s.drop()
		}
	})
}

// drop вызывается под s.mu.
func (s *singOut) drop() {
	if s.live != nil {
		s.live.close()
		s.live = nil
	}
}

// Rebind бросает подключение: сеть компьютера сменилась, следующее соединение откроет новое.
func (s *singOut) Rebind() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop()
}

// dial открывает сокет к серверу и считает его трафик.
func (s *singOut) dial(ctx context.Context, target xnet.Destination) (net.Conn, error) {
	conn, err := internet.DialSystem(ctx, target, nil)
	if err != nil {
		return nil, err
	}
	return &stat.CounterConnection{Connection: conn, ReadCounter: s.down, WriteCounter: s.up}, nil
}

func (s *singOut) Dispatch(ctx context.Context, link *buf.Link) {
	dispatch(ctx, s.ctx, link, s.process)
}

func (s *singOut) process(ctx context.Context, link *buf.Link) error {
	target, link, err := destination(ctx, s.link.Protocol, link)
	if err != nil {
		return err
	}
	live, err := s.acquire()
	if err != nil {
		return err
	}
	defer s.release()
	address := socksaddr(target)
	dialCtx, stopDial := context.WithTimeout(ctx, singDial)
	defer stopDial()
	if target.Network == xnet.Network_UDP {
		conn, err := live.dialUDP(dialCtx, address)
		if err != nil {
			return err
		}
		defer conn.Close()
		packets := &singPackets{conn, target}
		return relay(ctx, s.instance, link, packets, packets)
	}
	conn, err := live.dialTCP(dialCtx, address)
	if err != nil {
		return err
	}
	defer conn.Close()
	return relay(ctx, s.instance, link, buf.NewReader(conn), buf.NewWriter(conn))
}

func (s *singOut) Tag() string  { return s.tag }
func (s *singOut) Start() error { return nil }
func (s *singOut) Close() error {
	s.cancel()
	s.Rebind()
	return nil
}
func (s *singOut) SenderSettings() *serial.TypedMessage { return nil }
func (s *singOut) ProxySettings() *serial.TypedMessage  { return nil }

func socksaddr(target xnet.Destination) M.Socksaddr {
	return M.ParseSocksaddrHostPort(target.Address.String(), uint16(target.Port))
}

// singPackets — UDP через сервер: у каждого пакета свой адрес.
type singPackets struct {
	net.PacketConn
	target xnet.Destination
}

func (p *singPackets) ReadMultiBuffer() (buf.MultiBuffer, error) {
	b := buf.New()
	n, from, err := p.ReadFrom(b.Extend(buf.Size))
	if err != nil {
		b.Release()
		return nil, err
	}
	b.Resize(0, int32(n))
	source := p.target
	// Обращались к имени — отвечает уже IP. Программе важен адрес, который она знает
	if address := M.SocksaddrFromNet(from); address.IsIP() && !p.target.Address.Family().IsDomain() {
		source = xnet.UDPDestination(xnet.IPAddress(address.Addr.Unmap().AsSlice()), xnet.Port(address.Port))
	}
	b.UDP = &source
	return buf.MultiBuffer{b}, nil
}

func (p *singPackets) WriteMultiBuffer(packets buf.MultiBuffer) error {
	defer buf.ReleaseMulti(packets)
	for _, packet := range packets {
		target := p.target
		if packet.UDP != nil {
			target = *packet.UDP
		}
		if _, err := p.WriteTo(packet.Bytes(), socksaddr(target)); err != nil {
			return err
		}
	}
	return nil
}

type tuicClient struct{ *tuic.Client }

func (s *singOut) newTUIC() (singClient, error) {
	server, err := resolve(s.ctx, s.link.Host, s.link.Port, false)
	if err != nil {
		return nil, err
	}
	var id [16]byte
	if _, err := hex.Decode(id[:], []byte(strings.ReplaceAll(s.link.UUID, "-", ""))); err != nil {
		return nil, err
	}
	client, err := tuic.NewClient(tuic.ClientOptions{
		Context: s.ctx, Dialer: singDialer{s}, ServerAddress: M.SocksaddrFromNetIP(server), TLSConfig: &quicTLS{s.tls.GetTLSConfig()},
		UUID: id, Password: s.link.Password, CongestionControl: s.link.Or("congestion_control", "bbr"),
		UDPStream: s.link.Params["udp_relay_mode"] == "quic",
	})
	if err != nil {
		return nil, err
	}
	return tuicClient{client}, nil
}

func (c tuicClient) dialTCP(ctx context.Context, target M.Socksaddr) (net.Conn, error) {
	return c.DialConn(ctx, target)
}
func (c tuicClient) dialUDP(ctx context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	return c.ListenPacket(ctx)
}
func (c tuicClient) close() { c.CloseWithError(net.ErrClosed) }

type singDialer struct{ out *singOut }

func (d singDialer) DialContext(_ context.Context, _ string, target M.Socksaddr) (net.Conn, error) {
	return d.out.dial(d.out.ctx, xnet.DestinationFromAddr(target.UDPAddr()))
}

func (d singDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("не нужно")
}

// quicTLS — настройки TLS в том виде, какой ждёт sing: само рукопожатие делает QUIC.
type quicTLS struct{ config *stdtls.Config }

func (q *quicTLS) ServerName() string                    { return q.config.ServerName }
func (q *quicTLS) SetServerName(name string)             { q.config.ServerName = name }
func (q *quicTLS) NextProtos() []string                  { return q.config.NextProtos }
func (q *quicTLS) SetNextProtos(protos []string)         { q.config.NextProtos = protos }
func (q *quicTLS) HandshakeTimeout() time.Duration       { return singDial }
func (q *quicTLS) SetHandshakeTimeout(time.Duration)     {}
func (q *quicTLS) STDConfig() (*stdtls.Config, error)    { return q.config, nil }
func (q *quicTLS) Client(net.Conn) (singtls.Conn, error) { return nil, errors.New("не нужно") }
func (q *quicTLS) Clone() singtls.Config                 { return &quicTLS{q.config.Clone()} }

type anyTLSClient struct{ *anytls.Client }

func (s *singOut) newAnyTLS() (singClient, error) {
	client, err := anytls.NewClient(s.ctx, anytls.ClientConfig{
		Password: s.link.Password, DialOut: s.dialTLS, Logger: logger.NOP(),
		IdleSessionCheckInterval: 30 * time.Second, IdleSessionTimeout: 30 * time.Second,
	})
	if err != nil {
		return nil, err
	}
	return anyTLSClient{client}, nil
}

// dialTLS открывает подключение, которым потом пользуются многие соединения, поэтому живёт оно дольше того, кто его открыл.
func (s *singOut) dialTLS(ctx context.Context) (net.Conn, error) {
	conn, err := s.dial(s.ctx, xnet.TCPDestination(xnet.ParseAddress(s.link.Host), xnet.Port(s.link.Port)))
	if err != nil {
		return nil, err
	}
	secure := tls.UClient(conn, s.tls.GetTLSConfig(), tls.GetFingerprint(s.tls.Fingerprint)).(*tls.UConn)
	if err := secure.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	return secure, nil
}

func (c anyTLSClient) dialTCP(ctx context.Context, target M.Socksaddr) (net.Conn, error) {
	return c.CreateProxy(ctx, target)
}

func (c anyTLSClient) dialUDP(ctx context.Context, target M.Socksaddr) (net.PacketConn, error) {
	conn, err := c.CreateProxy(ctx, uot.RequestDestination(uot.Version))
	if err != nil {
		return nil, err
	}
	return uot.NewLazyConn(conn, uot.Request{Destination: target}), nil
}

func (c anyTLSClient) close() { c.Close() }
