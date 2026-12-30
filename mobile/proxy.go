package mobile

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"time"
)

// Proxy — вход для проверок самого приложения: оно исключено из VPN. Слушает только этот телефон, порт случайный, вход по
// паролю: другим приложениям им не воспользоваться.
type Proxy struct {
	Port     int
	User     string
	Password string
	server   *http.Server
	cancel   context.CancelFunc
}

// Proxy ведёт соединения через сервер, пока его не закроют.
func (c *Core) Proxy(uri string) (*Proxy, error) {
	server, err := c.server("", uri)
	if err != nil {
		return nil, err
	}
	dial, err := c.engine.Dialer(server)
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &Proxy{Port: listener.Addr().(*net.TCPAddr).Port, User: "app", Password: rand.Text(), cancel: cancel}
	login := []byte("Basic " + base64.StdEncoding.EncodeToString([]byte(p.User+":"+p.Password)))
	p.server = &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Proxy-Authorization")), login) != 1 {
			w.Header().Set("Proxy-Authenticate", `Basic realm="app"`)
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		remote, err := dial(ctx, "tcp", r.Host)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer remote.Close()
		local, buffered, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer local.Close()
		stop := context.AfterFunc(ctx, func() { local.Close(); remote.Close() }) // чужие соединения Close сервера не трогает
		defer stop()
		if _, err := io.WriteString(local, "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
			return
		}
		go func() {
			io.Copy(remote, buffered)
			remote.Close()
		}()
		io.Copy(local, remote)
	})}
	go p.server.Serve(listener)
	return p, nil
}

func (p *Proxy) Close() {
	p.cancel()
	p.server.Close()
}
