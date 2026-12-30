package core

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	awgconn "github.com/amnezia-vpn/amneziawg-go/conn"
	awg "github.com/amnezia-vpn/amneziawg-go/device"
	awgtun "github.com/amnezia-vpn/amneziawg-go/tun"
	xnet "github.com/xtls/xray-core/common/net"
	xray "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/wireguard"

	"github.com/1vilka/core/amnezia"
	"github.com/1vilka/core/vless"
)

const testMask = "Jc = 4\nJmin = 40\nJmax = 70\nS1 = 15\nS2 = 116\nS3 = 20\nS4 = 9\nH1 = 100-200\nH2 = 300-400\nH3 = 500-600\nH4 = 700-800\n" +
	"I1 = <b 0xc700000001><r 16><t>\n"

// forwarder — выход сервера: любые соединения из туннеля он отдаёт проверочным сайту и эху на этом компьютере.
type forwarder struct {
	site string
	echo string
	seen atomic.Int32
}

func (f *forwarder) HandleConnection(conn xnet.Conn, target xnet.Destination) {
	defer conn.Close()
	f.seen.Add(1)
	network, address := "tcp", f.site
	if target.Network == xnet.Network_UDP {
		network, address = "udp", f.echo
	}
	out, err := net.Dial(network, address)
	if err != nil {
		return
	}
	defer out.Close()
	go io.Copy(out, conn)
	io.Copy(conn, out)
}

// amneziaServer поднимает настоящий сервер AmneziaWG и возвращает файл для подключения к нему.
func amneziaServer(t *testing.T, mask string, f *forwarder) *amnezia.Config {
	key := func() *ecdh.PrivateKey {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	host, err := xray.New(&xray.Config{}) // стеку нужен контекст ядра
	if err != nil {
		t.Fatal(err)
	}
	server, client := key(), key()
	probe, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	port := probe.LocalAddr().(*net.UDPAddr).Port
	probe.Close()

	tun, _, err := wireguard.CreateNetTUN(host.Ctx, []netip.Addr{netip.MustParseAddr("10.9.0.1")}, nil, 1376, f)
	if err != nil {
		t.Fatal(err)
	}
	quiet := &awg.Logger{Verbosef: awg.DiscardLogf, Errorf: t.Logf}
	device := awg.NewDevice(&amneziaTun{Device: tun, events: make(chan awgtun.Event)}, awgconn.NewDefaultBind(), quiet)
	settings := "private_key=" + hex.EncodeToString(server.Bytes()) + fmt.Sprintf("\nlisten_port=%d\n", port)
	for _, line := range strings.Split(strings.TrimSpace(mask), "\n") {
		if name, value, ok := strings.Cut(line, " = "); ok {
			settings += strings.ToLower(name) + "=" + value + "\n"
		}
	}
	settings += "public_key=" + hex.EncodeToString(client.PublicKey().Bytes()) + "\nallowed_ip=10.9.0.2/32\n"
	if err := device.IpcSet(settings); err != nil {
		t.Fatal(err)
	}
	if err := device.Up(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(device.Close)

	text := func(k []byte) string { return base64.StdEncoding.EncodeToString(k) }
	config, err := amnezia.Parse(fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.9.0.2/32\n%s[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:%d\n",
		text(client.Bytes()), mask, text(server.PublicKey().Bytes()), port))
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func testSite(t *testing.T) (*forwarder, string) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/big" {
			io.CopyN(w, zeros{}, 8<<20)
			return
		}
		w.WriteHeader(204)
	}))
	t.Cleanup(site.Close)
	echo, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		data := make([]byte, 2000)
		for {
			n, from, err := echo.ReadFrom(data)
			if err != nil {
				return
			}
			echo.WriteTo(data[:n], from)
		}
	}()
	return &forwarder{site: site.Listener.Addr().String(), echo: echo.LocalAddr().String()}, site.Listener.Addr().String()
}

func ping(e *Engine, address string) error {
	target, _ := xnet.ParseDestination("udp:" + address)
	conn, err := xray.Dial(context.Background(), e.instance, target)
	if err != nil {
		return err
	}
	defer conn.Close()
	answer := make(chan error, 1)
	go func() {
		data := make([]byte, 100)
		n, err := conn.Read(data)
		if err == nil && string(data[:n]) != "привет" {
			err = fmt.Errorf("пришло %q", data[:n])
		}
		answer <- err
	}()
	conn.Write([]byte("привет"))
	select {
	case err := <-answer:
		return err
	case <-time.After(3 * time.Second):
		return context.DeadlineExceeded
	}
}

func TestAmnezia(t *testing.T) {
	for name, mask := range map[string]string{"AmneziaWG": testMask, "WireGuard": ""} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, _ := testSite(t)
			config := amneziaServer(t, mask, f)
			e, err := Start(Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			const outside = "http://203.0.113.5" // такого адреса нет: ответить может только сервер из туннеля
			if _, err := e.Measure(ctx, config, outside); err != nil {
				t.Fatal("замер:", err)
			}
			client, err := e.Client(config)
			if err != nil {
				t.Fatal(err)
			}
			response, err := client.Get(outside + "/big")
			if err != nil {
				t.Fatal(err)
			}
			if n, err := io.Copy(io.Discard, response.Body); n != 8<<20 || err != nil {
				t.Error("получено", n, err)
			}
			client.CloseIdleConnections()
			servers, direct := e.Traffic()
			if got := servers[config.Identity()]; got < 8<<20 || got > 10<<20 || direct != 0 {
				t.Error("посчитано", got, direct)
			}
			if err := e.Use(config); err != nil {
				t.Fatal(err)
			}
			if err := ping(e, "203.0.113.5:5000"); err != nil {
				t.Error("UDP:", err)
			}

			// Ядро для замеров отпускает подключение сразу, а потом поднимает его заново
			out := e.instance.Outbound.GetHandler(e.servers[config.Identity()]).(*amneziaOut)
			live := func() bool { out.mu.Lock(); defer out.mu.Unlock(); return out.live != nil }
			e.Use(deadServer(t))
			for end := time.Now().Add(5 * time.Second); live() && time.Now().Before(end); {
				time.Sleep(20 * time.Millisecond)
			}
			if live() {
				t.Error("подключение не закрылось")
			}
			e.Use(config)
			conn, err := through(e, "203.0.113.5:80")
			if err != nil || get(conn) != nil {
				t.Fatal("после паузы нет связи", err)
			}
			// Сеть сменилась: сокет новый, а соединение прежнее
			out.Rebind()
			if err := get(conn); err != nil {
				t.Error("соединение не пережило смену сети:", err)
			}
		})
	}
}

// deadServer — мёртвый сервер: переключение на него обрывает соединения.
func deadServer(t *testing.T) *vless.Link {
	return vless.Parse(fmt.Sprintf("vless://%s@127.0.0.1:%d?type=tcp", id, freePort(t)))
}

func TestAmneziaDeadServer(t *testing.T) {
	f, _ := testSite(t)
	config := amneziaServer(t, testMask, f)
	other := *config
	other.Port = freePort(t)
	e, err := Start(Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := e.Measure(ctx, &other, "http://203.0.113.5"); err == nil {
		t.Error("мёртвый сервер ответил")
	}
	broken := *config
	broken.Mask = map[string]string{"i1": "<неизвестно 1>"}
	if _, err := e.Client(&broken); err == nil {
		t.Error("непонятная маскировка принята")
	}
}

// Как в жизни: одно по правилу идёт через Amnezia, UDP — тоже, остальное — через основной сервер.
func TestRoutes(t *testing.T) {
	f, address := testSite(t)
	config := amneziaServer(t, testMask, f)
	main, _ := server(t, "ws")
	o := Options{Sites: []Site{{"203.0.113.0/24", "own/awg"}}, UDP: "own/awg"}
	e, err := Start(o)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if err := e.Use(main); err != nil {
		t.Fatal(err)
	}
	if err := e.Route("own/awg", config); err != nil {
		t.Fatal(err)
	}
	seen := func(what string, want int32, do func() error) {
		t.Helper()
		before := f.seen.Load()
		if err := do(); err != nil {
			t.Error(what, err)
		}
		if got := f.seen.Load() - before; got != want {
			t.Errorf("%s: через Amnezia %d, а должно быть %d", what, got, want)
		}
	}
	open := func(address string) func() error {
		return func() error {
			conn, err := through(e, address)
			if err != nil {
				return err
			}
			defer conn.Close()
			return get(conn)
		}
	}
	seen("сайт по правилу", 1, open("203.0.113.5:80"))
	seen("остальное", 0, open(address))
	seen("UDP", 1, func() error { return ping(e, "198.51.100.7:5000") })

	// Тот же сервер ещё раз — соединения живут
	conn, err := through(e, "203.0.113.5:80")
	if err != nil || get(conn) != nil {
		t.Fatal(err)
	}
	e.Route("own/awg", config)
	if err := get(conn); err != nil {
		t.Error("соединение оборвалось без причины:", err)
	}
	if e.RouteReceived("own/awg") == 0 {
		t.Error("трафик по правилу не посчитан")
	}

	// Сервер не отвечает: правило работает через основной, а не напрямую и не в никуда
	o.Sites = []Site{{"127.0.0.1", "own/awg"}}
	if err := e.SetRules(o); err != nil {
		t.Fatal(err)
	}
	e.Route("own/awg", nil)
	direct := func() int64 { _, d := e.Traffic(); return d }
	before := direct()
	seen("запасной путь", 0, open(address))
	if direct() != before {
		t.Error("ушло мимо VPN")
	}
	o.Sites = []Site{{"127.0.0.1", "новый"}} // сервер, о котором ядро ещё не слышало
	if err := e.SetRules(o); err != nil {
		t.Fatal(err)
	}
	seen("незнакомый сервер", 0, open(address))
}
