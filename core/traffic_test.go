package core

import (
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

// Известный объём идёт каждым путём и должен попасть только в свой счётчик.
func TestTraffic(t *testing.T) {
	const size, down = 5 << 20, 7 << 20
	site, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer site.Close()
	go func() {
		for {
			conn, err := site.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.CopyN(conn, conn, 1)
				io.CopyN(io.Discard, conn, size)
				io.CopyN(conn, zeros{}, down)
			}()
		}
	}()
	port := site.Addr().(*net.TCPAddr).Port
	e, err := Start(Options{Sites: []Site{{"localhost", "direct"}}})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	traffic := func() (vpn, direct int64) {
		servers, direct := e.Traffic()
		for _, bytes := range servers {
			vpn += bytes
		}
		return vpn, direct
	}
	exchange := func(host string) (vpn, direct int64) {
		t.Helper()
		vpnBefore, directBefore := traffic()
		conn, err := through(e, fmt.Sprintf("%s:%d", host, port))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		// Как настоящая программа: сначала короткое приветствие, потом данные
		conn.Write([]byte{1})
		io.ReadFull(conn, make([]byte, 1))
		io.CopyN(conn, zeros{}, size)
		if n, _ := io.CopyN(io.Discard, conn, down); n != down {
			t.Fatal("получено", n)
		}
		vpn, direct = traffic()
		return vpn - vpnBefore, direct - directBefore
	}
	near := func(got int64) bool { return got >= size+down && got < (size+down)*102/100 }
	for _, network := range []string{"raw", "ws"} {
		link, _ := server(t, network)
		if err := e.Use(link); err != nil {
			t.Fatal(err)
		}
		if vpn, direct := exchange("127.0.0.1"); !near(vpn) || direct != 0 {
			t.Errorf("%s: через VPN %d, напрямую %d", network, vpn, direct)
		}
		if vpn, direct := exchange("localhost"); vpn != 0 || !near(direct) {
			t.Errorf("%s, мимо VPN: через VPN %d, напрямую %d", network, vpn, direct)
		}
	}
	checkFlow(t, e, 4*(down-size))
}

// Скачанное и отправленное не должны поменяться местами, а их сумма — разойтись с Traffic.
func checkFlow(t *testing.T, e *Engine, more int64) {
	t.Helper()
	down, up := e.Flow()
	servers, sum := e.Traffic()
	for _, bytes := range servers {
		sum += bytes
	}
	if down+up != sum || down-up < more*98/100 || down-up > more*102/100 {
		t.Errorf("скачано %d, отправлено %d, всего %d", down, up, sum)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }
