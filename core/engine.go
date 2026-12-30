// Package core держит ядро Xray внутри программы.
package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/outbound"
	xnet "github.com/xtls/xray-core/common/net"
	xserial "github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	xray "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/proxy/trojan"
	vlessout "github.com/xtls/xray-core/proxy/vless/outbound"

	"github.com/1vilka/core/amnezia"
	"github.com/1vilka/core/link"
	"github.com/1vilka/core/proxy"
	"github.com/1vilka/core/vless"
)

type Engine struct {
	instance *xray.Instance
	proxy    *switcher
	ads      *adBlocker

	sharePort int
	linger    time.Duration

	mu      sync.Mutex
	shared  bool
	servers map[string]string    // Identity → тег выхода
	routes  map[string]*switcher // id сервера → выход для правил, которые на него ссылаются
	next    int
}

func Start(o Options) (*Engine, error) {
	parsed, err := serial.DecodeJSONConfig(bytes.NewReader(baseConfig(o)))
	if err != nil {
		return nil, err
	}
	config, err := parsed.Build()
	if err != nil {
		return nil, err
	}
	instance, err := xray.New(config)
	if err != nil {
		return nil, err
	}
	e := &Engine{instance: instance, proxy: newSwitcher(tagProxy, nil), ads: &adBlocker{}, sharePort: SharePort,
		linger: lingerIdle, servers: map[string]string{}, routes: map[string]*switcher{}}
	if o.Tun {
		e.linger = lingerTunnel
	}
	for _, handler := range []outbound.Handler{e.proxy, e.ads} {
		if err := instance.Outbound.AddHandler(instance.Ctx, handler); err != nil {
			instance.Close()
			return nil, err
		}
	}
	if err := e.addRoutes(o); err != nil {
		instance.Close()
		return nil, err
	}
	if err := instance.Start(); err != nil {
		instance.Close()
		return nil, err
	}
	return e, nil
}

func (e *Engine) Close() error { return e.instance.Close() }

// Received — сколько байт пришло через текущий сервер с запуска.
func (e *Engine) Received() int64 { return e.proxy.received.Load() }

// Blocked — сколько соединений с рекламой и слежкой оборвано с запуска.
func (e *Engine) Blocked() int64 { return e.ads.blocked.Load() }

// Traffic — сколько байт прошло через каждый сервер (по Identity) и напрямую с запуска, в обе стороны.
// Первую пачку каждого соединения (обычно 1–2 КБ приветствия TLS) Xray не считает: на общих цифрах это незаметно.
func (e *Engine) Traffic() (servers map[string]int64, direct int64) {
	stats := e.instance.Stats
	total := func(tag string) (sum int64) {
		for _, way := range []string{"uplink", "downlink"} {
			if counter := stats.GetCounter("outbound>>>" + tag + ">>>traffic>>>" + way); counter != nil {
				sum += counter.Value()
			}
		}
		return sum
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	servers = map[string]int64{}
	for id, tag := range e.servers {
		servers[id] = total(tag)
	}
	return servers, total(tagDirect)
}

// Flow — сколько байт скачано и отправлено с запуска, через серверы и напрямую вместе.
func (e *Engine) Flow() (down, up int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, tag := range append(slices.Collect(maps.Values(e.servers)), tagDirect) {
		if counter := e.instance.Stats.GetCounter("outbound>>>" + tag + ">>>traffic>>>downlink"); counter != nil {
			down += counter.Value()
		}
		if counter := e.instance.Stats.GetCounter("outbound>>>" + tag + ">>>traffic>>>uplink"); counter != nil {
			up += counter.Value()
		}
	}
	return down, up
}

// Use направляет трафик на сервер. Соединения прежнего сервера обрываются.
func (e *Engine) Use(server link.Link) error {
	handler, err := e.handler(server)
	if err != nil {
		return err
	}
	e.proxy.use(handler)
	return nil
}

// Route задаёт сервер для правил, которые на него ссылаются. С nil они работают через основной: связь важнее выбора.
// Если ничего не изменилось, соединения не рвутся.
func (e *Engine) Route(id string, server link.Link) error {
	var handler outbound.Handler
	if server != nil {
		var err error
		if handler, err = e.handler(server); err != nil {
			return err
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	route, err := e.route(id)
	if err != nil {
		return err
	}
	route.mu.Lock()
	same := route.current == handler
	route.mu.Unlock()
	if !same {
		route.use(handler)
	}
	return nil
}

// RouteReceived — сколько байт пришло по правилам, которые ссылаются на этот сервер.
func (e *Engine) RouteReceived(id string) int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	if route := e.routes[id]; route != nil {
		return route.received.Load()
	}
	return 0
}

// route вызывается под e.mu.
func (e *Engine) route(id string) (*switcher, error) {
	if route := e.routes[id]; route != nil {
		return route, nil
	}
	route := newSwitcher(outboundTag(id), e.proxy)
	if err := e.instance.Outbound.AddHandler(e.instance.Ctx, route); err != nil {
		return nil, err
	}
	e.routes[id] = route
	return route, nil
}

func (e *Engine) addRoutes(o Options) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, id := range o.Routes() {
		if _, err := e.route(id); err != nil {
			return err
		}
	}
	return nil
}

// Rebind — сеть компьютера сменилась: подключениям, которые держит сама программа, нужны новые сокеты.
func (e *Engine) Rebind() {
	e.mu.Lock()
	var outs []interface{ Rebind() }
	for _, tag := range e.servers {
		if out, ok := e.instance.Outbound.GetHandler(tag).(interface{ Rebind() }); ok {
			outs = append(outs, out)
		}
	}
	e.mu.Unlock()
	for _, out := range outs {
		out.Rebind()
	}
}

// SetRules меняет, что идёт мимо VPN, не трогая туннель. Открытые через сервер соединения рвутся:
// программы откроют их заново уже по новым правилам.
func (e *Engine) SetRules(o Options) error {
	var parsed conf.RouterConfig
	if err := json.Unmarshal(marshal(routing(o)), &parsed); err != nil {
		return err
	}
	config, err := parsed.Build()
	if err != nil {
		return err
	}
	if err := e.addRoutes(o); err != nil {
		return err
	}
	if err := e.instance.Router.ReloadRules(config, false); err != nil {
		return err
	}
	e.proxy.reset()
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, route := range e.routes {
		route.reset()
	}
	return nil
}

// Measure делает настоящий запрос через сервер: порт может быть открыт, а VPN не работать.
// Первый запрос тратит время на рукопожатия с сервером и сайтом, поэтому задержку показывает второй, по готовому
// соединению: это один путь туда и обратно, как в замерах скорости.
func (e *Engine) Measure(ctx context.Context, server link.Link, url string) (time.Duration, error) {
	client, err := e.Client(server)
	if err != nil {
		return 0, err
	}
	defer client.CloseIdleConnections()
	first, err := ask(ctx, client, url)
	if err != nil {
		return 0, err
	}
	// Сервер уже ответил, так что неудача второго запроса ничего не меняет, и долго его не ждём
	ctx, cancel := context.WithTimeout(ctx, max(first, time.Second))
	defer cancel()
	if second, err := ask(ctx, client, url); err == nil {
		return min(first, second), nil
	}
	return first, nil
}

func ask(ctx context.Context, client *http.Client, url string) (time.Duration, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	response, err := client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	if response.StatusCode != http.StatusNoContent && response.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("код %d", response.StatusCode)
	}
	return time.Since(start), nil
}

// Client отправляет запросы через сервер, а с nil — напрямую, мимо туннеля.
func (e *Engine) Client(server link.Link) (*http.Client, error) {
	dial, err := e.Dialer(server)
	if err != nil {
		return nil, err
	}
	return &http.Client{Transport: &http.Transport{DialContext: dial, ForceAttemptHTTP2: true}}, nil
}

// Dialer открывает соединения TCP через сервер, а с nil — напрямую.
func (e *Engine) Dialer(server link.Link) (func(ctx context.Context, network, address string) (net.Conn, error), error) {
	tag := tagDirect
	if server != nil {
		handler, err := e.handler(server)
		if err != nil {
			return nil, err
		}
		tag = handler.Tag()
	}
	return func(ctx context.Context, _, address string) (net.Conn, error) {
		target, err := xnet.ParseDestination("tcp:" + address)
		if err != nil {
			return nil, err
		}
		// Соединение живёт дольше запроса, который его открыл
		ctx = session.ContextWithContent(context.WithoutCancel(ctx), &session.Content{})
		return xray.Dial(session.SetForcedOutboundTagToContext(ctx, tag), e.instance, target)
	}, nil
}

// buildOutbound собирает выход к серверу. Разбор JSON в Xray не пропускает VLESS без шифрования на публичный адрес,
// и Trojan без TLS тоже, хотя само ядро с ними работает, а такие серверы (обычно ws) встречаются. Поэтому собираем с локальным адресом
// и подставляем настоящий.
func buildOutbound(tag string, server link.Link) (*xray.OutboundHandlerConfig, error) {
	var data []byte
	plain, host := false, server.Address()
	switch server := server.(type) {
	case *vless.Link:
		local := *server
		if plain = server.Security() == "none" && server.Or("encryption", "none") == "none"; plain {
			local.Host = "127.0.0.1"
		}
		data = outboundConfig(tag, &local)
	case *proxy.Link:
		local := *server
		if plain = server.Security() == "none" && server.Protocol == proxy.Trojan; plain {
			local.Host = "127.0.0.1"
		}
		data = proxyConfig(tag, &local)
	default:
		return nil, fmt.Errorf("неизвестное подключение: %T", server)
	}
	var detour conf.OutboundDetourConfig
	if err := json.Unmarshal(data, &detour); err != nil {
		return nil, err
	}
	config, err := detour.Build()
	if err != nil || !plain {
		return config, err
	}
	settings, err := config.ProxySettings.GetInstance()
	if err != nil {
		return nil, err
	}
	address := xnet.NewIPOrDomain(xnet.ParseAddress(host))
	switch settings := settings.(type) {
	case *vlessout.Config:
		settings.Vnext.Address = address
		config.ProxySettings = xserial.ToTypedMessage(settings)
	case *trojan.ClientConfig:
		settings.Server.Address = address
		config.ProxySettings = xserial.ToTypedMessage(settings)
	default:
		return nil, fmt.Errorf("неожиданные настройки выхода: %T", settings)
	}
	return config, nil
}

func (e *Engine) handler(server link.Link) (outbound.Handler, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	id := server.Identity()
	if tag, ok := e.servers[id]; ok {
		return e.instance.Outbound.GetHandler(tag), nil
	}
	e.next++
	tag := fmt.Sprintf("server-%d", e.next)
	own, err := e.ownOut(tag, server)
	if err != nil {
		return nil, err
	}
	if own != nil {
		err = e.instance.Outbound.AddHandler(e.instance.Ctx, own)
	} else {
		var config *xray.OutboundHandlerConfig
		if config, err = buildOutbound(tag, server); err == nil {
			err = xray.AddOutboundHandler(e.instance, config)
		}
	}
	if err != nil {
		return nil, err
	}
	e.servers[id] = tag
	return e.instance.Outbound.GetHandler(tag), nil
}

// ownOut — выход для протоколов, которых в Xray нет. nil — протокол есть в Xray.
func (e *Engine) ownOut(tag string, server link.Link) (outbound.Handler, error) {
	switch server := server.(type) {
	case *amnezia.Config:
		return noNil(newAmneziaOut(e.instance, tag, server, e.linger))
	case *proxy.Link:
		if server.Protocol == proxy.TUIC || server.Protocol == proxy.AnyTLS {
			return noNil(newSingOut(e.instance, tag, server, e.linger))
		}
	}
	return nil, nil
}

func noNil[T outbound.Handler](out T, err error) (outbound.Handler, error) {
	if err != nil {
		return nil, err // не out: nil внутри интерфейса уже не nil
	}
	return out, nil
}
