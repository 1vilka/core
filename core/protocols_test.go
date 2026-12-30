package core

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	stdtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/anytls/sing-anytls"
	"github.com/anytls/sing-anytls/padding"
	"github.com/sagernet/sing-quic/tuic"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	singtls "github.com/sagernet/sing/common/tls"
	"github.com/sagernet/sing/common/uot"
	xnet "github.com/xtls/xray-core/common/net"
	xray "github.com/xtls/xray-core/core"

	"github.com/1vilka/core/link"
	"github.com/1vilka/core/proxy"
)

const password = "пароль+/="

// certificate — самоподписанный сертификат для vpn.example и его отпечаток для параметра pcs.
func certificate(t *testing.T) (stdtls.Certificate, object, string) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "vpn.example"}, DNSNames: []string{"vpn.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, _ := x509.MarshalPKCS8PrivateKey(key)
	lines := func(kind string, data []byte) []string {
		return strings.Split(strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}))), "\n")
	}
	return stdtls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		object{"certificate": lines("CERTIFICATE", der), "key": lines("PRIVATE KEY", private)}, fmt.Sprintf("%x", sha256.Sum256(der))
}

func xrayServer(t *testing.T, port int, protocol string, settings, stream object) {
	instance, err := xray.StartInstance("json", marshal(object{
		"log":       object{"loglevel": "none"},
		"inbounds":  []object{{"listen": "127.0.0.1", "port": port, "protocol": protocol, "settings": settings, "streamSettings": stream}},
		"outbounds": []object{{"protocol": "freedom", "settings": object{"finalRules": []object{{"action": "allow"}}}}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
}

func escape(text string) string {
	var out strings.Builder
	for _, b := range []byte(text) {
		fmt.Fprintf(&out, "%%%02X", b)
	}
	return out.String()
}

func TestProtocols(t *testing.T) {
	cert, xrayCert, pin := certificate(t)
	tls := func(alpn ...string) object {
		return object{"certificates": []object{xrayCert}, "alpn": alpn}
	}
	hysteria := func(masks ...object) object {
		return object{"network": "hysteria", "hysteriaSettings": object{"version": 2, "auth": password}, "security": "tls", "tlsSettings": tls("h3"),
			"finalmask": object{"udp": masks}}
	}
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	const secure = "?sni=vpn.example&pcs="

	for name, start := range map[string]func(t *testing.T, port int) string{
		"VMess ws": func(t *testing.T, port int) string {
			xrayServer(t, port, "vmess", object{"clients": []object{{"id": id}}}, object{"network": "ws", "wsSettings": object{"path": "/a"}})
			return "vmess://" + base64.StdEncoding.EncodeToString(marshal(object{
				"v": "2", "ps": "Дом", "add": "127.0.0.1", "port": port, "id": id, "aid": 0, "scy": "auto", "net": "ws", "type": "none", "path": "/a", "tls": ""}))
		},
		"VMess": func(t *testing.T, port int) string {
			xrayServer(t, port, "vmess", object{"clients": []object{{"id": id}}}, object{"network": "raw"})
			return fmt.Sprintf("vmess://%s@127.0.0.1:%d?type=tcp&encryption=chacha20-poly1305", id, port)
		},
		"Trojan": func(t *testing.T, port int) string {
			xrayServer(t, port, "trojan", object{"clients": []object{{"password": password}}}, object{"network": "raw", "security": "tls", "tlsSettings": tls()})
			return fmt.Sprintf("trojan://%s@127.0.0.1:%d%s%s#Дом", escape(password), port, secure, pin)
		},
		"Trojan grpc": func(t *testing.T, port int) string {
			xrayServer(t, port, "trojan", object{"clients": []object{{"password": password}}},
				object{"network": "grpc", "grpcSettings": object{"serviceName": "s"}, "security": "tls", "tlsSettings": tls("h2")})
			return fmt.Sprintf("trojan://%s@127.0.0.1:%d%s%s&type=grpc&serviceName=s&alpn=h2", escape(password), port, secure, pin)
		},
		"Shadowsocks": func(t *testing.T, port int) string {
			xrayServer(t, port, "shadowsocks", object{"method": "chacha20-ietf-poly1305", "password": password, "network": "tcp,udp"}, nil)
			return fmt.Sprintf("ss://%s@127.0.0.1:%d#Дом", base64.RawURLEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:"+password)), port)
		},
		"Shadowsocks 2022": func(t *testing.T, port int) string {
			xrayServer(t, port, "shadowsocks", object{"method": "2022-blake3-aes-256-gcm", "password": key, "network": "tcp,udp"}, nil)
			return fmt.Sprintf("ss://2022-blake3-aes-256-gcm:%s@127.0.0.1:%d", escape(key), port)
		},
		"Hysteria2": func(t *testing.T, port int) string {
			xrayServer(t, port, "hysteria", object{"version": 2, "clients": []object{{"auth": password}}}, hysteria())
			return fmt.Sprintf("hysteria2://%s@127.0.0.1:%d/?sni=vpn.example&pinSHA256=%s", escape(password), port, pin)
		},
		"Hysteria2 salamander": func(t *testing.T, port int) string {
			xrayServer(t, port, "hysteria", object{"version": 2, "clients": []object{{"auth": password}}},
				hysteria(object{"type": "salamander", "settings": object{"password": "маска"}}))
			return fmt.Sprintf("hy2://%s@127.0.0.1:%d/?sni=vpn.example&pinSHA256=%s&obfs=salamander&obfs-password=%s&mport=%d-%d",
				escape(password), port, pin, escape("маска"), port, port)
		},
		"TUIC": func(t *testing.T, port int) string { return tuicServer(t, port, cert) + secure + pin },
		"TUIC quic": func(t *testing.T, port int) string {
			return tuicServer(t, port, cert) + secure + pin + "&udp_relay_mode=quic&congestion_control=cubic"
		},
		"AnyTLS": func(t *testing.T, port int) string { return anyTLSServer(t, port, cert) + secure + pin },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			uri := start(t, freePort(t))
			server, err := proxy.Parse(uri)
			if err != nil {
				t.Fatal(uri, err)
			}
			checkServer(t, server)

			wrong := *server
			wrong.Password, wrong.UUID = "другой", strings.Replace(server.UUID, "1", "2", 1)
			if wrong.Protocol == proxy.Shadowsocks && server.Password == key {
				wrong.Password = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32))
			}
			mustFail(t, &wrong, "с чужим паролем")
			if server.Security() == "tls" { // сертификат самоподписанный: без отпечатка ему верить нельзя
				strict := *server
				strict.Params = map[string]string{"sni": "vpn.example", "security": "tls", "type": server.Params["type"], "serviceName": server.Params["serviceName"],
					"obfs": server.Params["obfs"], "obfs-password": server.Params["obfs-password"]}
				mustFail(t, &strict, "с чужим сертификатом")
			}
		})
	}
}

func checkServer(t *testing.T, server link.Link) {
	t.Helper()
	f, site := testSite(t)
	e, err := Start(Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := e.Measure(ctx, server, "http://"+site); err != nil {
		t.Fatal("замер:", err)
	}
	client, err := e.Client(server)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Get("http://" + site + "/big")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := io.Copy(io.Discard, response.Body); n != 8<<20 || err != nil {
		t.Error("получено", n, err)
	}
	client.CloseIdleConnections()
	servers, direct := e.Traffic()
	if got := servers[server.Identity()]; got < 8<<20 || got > 10<<20 || direct != 0 {
		t.Error("посчитано", got, direct)
	}
	if err := e.Use(server); err != nil {
		t.Fatal(err)
	}
	if err := ping(e, f.echo); err != nil {
		t.Error("UDP:", err)
	}
	if err := bigPacket(e, f.echo); err != nil {
		t.Error("большой пакет UDP:", err)
	}
	// Сеть сменилась: следующее соединение должно открыться
	e.Rebind()
	if conn, err := through(e, site); err != nil || get(conn) != nil {
		t.Error("после смены сети нет связи", err)
	}
	// Подключение закрылось само, пока не было нужно, и поднимается заново
	time.Sleep(2 * lingerIdle)
	if conn, err := through(e, site); err != nil || get(conn) != nil {
		t.Error("после паузы нет связи", err)
	}
}

func bigPacket(e *Engine, address string) error {
	target, _ := xnet.ParseDestination("udp:" + address)
	conn, err := xray.Dial(context.Background(), e.instance, target)
	if err != nil {
		return err
	}
	defer conn.Close()
	packet := bytes.Repeat([]byte("я"), 700)
	conn.Write(packet)
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	got := make([]byte, 2000)
	n, err := conn.Read(got)
	if err == nil && !bytes.Equal(got[:n], packet) {
		err = fmt.Errorf("пришло %d байт из %d", n, len(packet))
	}
	return err
}

func mustFail(t *testing.T, server link.Link, what string) {
	t.Helper()
	_, site := testSite(t)
	e, err := Start(Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := e.Measure(ctx, server, "http://"+site); err == nil {
		t.Error("подключился", what)
	}
}

// singHandler — сервер для протоколов sing: выпускает соединения наружу.
type singHandler struct{}

func (singHandler) NewConnectionEx(_ context.Context, conn net.Conn, _, target M.Socksaddr, onClose N.CloseHandlerFunc) {
	defer N.CloseOnHandshakeFailure(conn, onClose, nil)
	if target.Fqdn == uot.MagicAddress {
		if request, err := uot.ReadRequest(conn); err == nil {
			forwardPackets(uot.NewConn(conn, *request))
		}
		return
	}
	out, err := net.Dial("tcp", target.String())
	if err != nil {
		return
	}
	defer out.Close()
	go func() { io.Copy(out, conn); out.Close() }()
	io.Copy(conn, out)
}

func (singHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	forwardPackets(bufio.NewNetPacketConn(conn))
	N.CloseOnHandshakeFailure(conn, onClose, nil)
}

func forwardPackets(conn net.PacketConn) {
	out, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer out.Close()
	go func() {
		data := make([]byte, 4000)
		for {
			n, from, err := out.ReadFrom(data)
			if err != nil {
				return
			}
			conn.WriteTo(data[:n], from)
		}
	}()
	data := make([]byte, 4000)
	for {
		n, to, err := conn.ReadFrom(data)
		if err != nil {
			return
		}
		out.WriteTo(data[:n], M.SocksaddrFromNet(to).UDPAddr())
	}
}

type singServerTLS struct{ quicTLS }

func (*singServerTLS) Start() error                          { return nil }
func (*singServerTLS) Close() error                          { return nil }
func (*singServerTLS) Server(net.Conn) (singtls.Conn, error) { return nil, io.EOF }

func tuicServer(t *testing.T, port int, cert stdtls.Certificate) string {
	config := &stdtls.Config{Certificates: []stdtls.Certificate{cert}, NextProtos: []string{"h3"}, MinVersion: stdtls.VersionTLS13}
	service, err := tuic.NewService[int](tuic.ServiceOptions{Context: context.Background(), Logger: logger.NOP(), TLSConfig: &singServerTLS{quicTLS{config}},
		UDPTimeout: time.Minute, Handler: singHandler{}})
	if err != nil {
		t.Fatal(err)
	}
	service.UpdateUsers([]int{0}, [][16]byte{{0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x41, 0x11, 0x81, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11}}, []string{password})
	listener, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Start(listener); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close(); listener.Close() })
	return fmt.Sprintf("tuic://%s:%s@127.0.0.1:%d", id, escape(password), port)
}

func anyTLSServer(t *testing.T, port int, cert stdtls.Certificate) string {
	service, err := anytls.NewService(anytls.ServiceConfig{PaddingScheme: padding.DefaultPaddingScheme, Users: []anytls.User{{Password: password}},
		Handler: singHandler{}, Logger: logger.NOP()})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := stdtls.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port), &stdtls.Config{Certificates: []stdtls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go service.NewConnection(context.Background(), conn, M.SocksaddrFromNet(conn.RemoteAddr()), nil)
		}
	}()
	return fmt.Sprintf("anytls://%s@127.0.0.1:%d", escape(password), port)
}
