package core

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	xray "github.com/xtls/xray-core/core"

	"github.com/1vilka/core/link"
	"github.com/1vilka/core/vless"
)

const id = "11111111-1111-4111-8111-111111111111"

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func server(t *testing.T, network string) (*vless.Link, *xray.Instance) {
	port := freePort(t)
	instance, err := xray.StartInstance("json", marshal(object{
		"log": object{"loglevel": "none"},
		"inbounds": []object{{"listen": "127.0.0.1", "port": port, "protocol": "vless",
			"settings":       object{"clients": []object{{"id": id}}, "decryption": "none"},
			"streamSettings": object{"network": network}}},
		// Проверяемый сайт в тесте живёт на 127.0.0.1, а сервер по умолчанию туда не пускает
		"outbounds": []object{{"protocol": "freedom", "settings": object{"finalRules": []object{{"action": "allow"}}}}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
	return vless.Parse(fmt.Sprintf("vless://%s@127.0.0.1:%d?type=%s&path=%%2F", id, port, network)), instance
}

// through открывает соединение так же, как программа из туннеля: через правила, а не через выбранный выход.
func through(e *Engine, address string) (net.Conn, error) {
	target, _ := xnet.ParseDestination("tcp:" + address)
	return xray.Dial(context.Background(), e.instance, target)
}

func get(conn net.Conn) error {
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	fmt.Fprint(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err == nil {
		response.Body.Close()
	}
	return err
}

func TestSwitchingServers(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer site.Close()
	address := site.Listener.Addr().String()
	raw, _ := server(t, "raw")
	ws, _ := server(t, "ws")
	dead := vless.Parse(fmt.Sprintf("vless://%s@127.0.0.1:%d?type=tcp", id, freePort(t)))

	e, err := Start(Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	if conn, err := through(e, address); err == nil && get(conn) == nil {
		t.Fatal("без сервера трафик ушёл наружу")
	}
	for name, link := range map[string]link.Link{"raw": raw, "ws": ws} {
		if delay, err := e.Measure(ctx, link, site.URL); err != nil {
			t.Errorf("%s: %v %v", name, delay, err)
		}
	}
	if e.Received() != 0 {
		t.Error("замер посчитан как трафик")
	}
	if _, err := e.Measure(ctx, dead, site.URL); err == nil {
		t.Error("мёртвый сервер ответил")
	}

	if err := e.Use(raw); err != nil {
		t.Fatal(err)
	}
	old, err := through(e, address)
	if err != nil || get(old) != nil {
		t.Fatal("нет связи через первый сервер", err)
	}
	if e.Received() == 0 {
		t.Error("трафик не посчитан")
	}
	if err := e.Use(ws); err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() { _, err := old.Read(make([]byte, 1)); closed <- err }()
	select {
	case err := <-closed:
		if err == nil {
			t.Error("старое соединение отдало данные")
		}
	case <-time.After(time.Second):
		t.Error("соединение прежнего сервера зависло")
	}
	if conn, err := through(e, address); err != nil || get(conn) != nil {
		t.Error("нет связи через второй сервер", err)
	}
}

// Задержка — время одного ответа по готовому соединению, а не вместе с рукопожатием.
func TestMeasureSkipsHandshake(t *testing.T) {
	const handshake = 300 * time.Millisecond
	var connections, requests atomic.Int32
	broken := false
	site := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if n := requests.Add(1); broken && n%2 == 0 {
			w.WriteHeader(500)
			return
		} else if n%2 == 1 {
			time.Sleep(handshake)
		}
		w.WriteHeader(204)
	}))
	site.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	site.Start()
	defer site.Close()
	raw, _ := server(t, "raw")
	e, err := Start(Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()

	if delay, err := e.Measure(t.Context(), raw, site.URL); err != nil || delay >= handshake {
		t.Error("в задержку попало рукопожатие:", delay, err)
	}
	if n := connections.Load(); n != 1 {
		t.Error("соединений:", n)
	}
	broken = true
	if delay, err := e.Measure(t.Context(), raw, site.URL); err != nil || delay < handshake {
		t.Error("сервер ответил, но счёлся мёртвым:", delay, err)
	}
}
