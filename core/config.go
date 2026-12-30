package core

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/1vilka/core/proxy"
	"github.com/1vilka/core/vless"
)

type object = map[string]any

const (
	tagTun    = "tun"
	tagProxy  = "proxy" // переключатель, см. switcher
	tagDirect = "direct"
	tagBlock  = "block"
	tagAds    = "ads" // как block, но со счётом, см. adBlocker
)

// Options задаёт, с чем запускается ядро. Всё, кроме Tun, меняется на ходу через SetRules.
type Options struct {
	Tun           bool     // false — только замеры, сеть компьютера не меняется
	RussianDirect bool     // российские сайты мимо VPN
	DirectApps    []string // пути программ, которые идут мимо VPN
	Sites         []Site   // правила пользователя
	Apps          []App    // программы, которым выбрали своё подключение
	TCP, UDP      string   // через какой сервер идёт остальное; пусто — через основной
	BlockAds      bool     // реклама и слежка; программ, которые идут мимо VPN, не касается
}

// App — программа (путь или папка с «\» на конце) и сервер, через который она работает.
type App struct {
	Path  string `json:"path"`
	Route string `json:"route"`
}

// Routes — серверы, на которые ссылаются правила, каждый один раз.
func (o Options) Routes() []string {
	var routes []string
	add := func(route string) {
		if route != "" && !builtin(route) && !slices.Contains(routes, route) {
			routes = append(routes, route)
		}
	}
	for _, site := range o.Sites {
		add(site.Route)
	}
	for _, app := range o.Apps {
		add(app.Route)
	}
	add(o.TCP)
	add(o.UDP)
	return routes
}

func builtin(route string) bool { return ValidRoute(route) || route == tagAds }

// outboundTag — выход для правила: встроенный или свой у каждого сервера.
func outboundTag(route string) string {
	if route == "" {
		return tagProxy
	}
	if builtin(route) {
		return route
	}
	return "via-" + route
}

// restRules — всё, что не попало в правила.
func restRules(o Options) []object {
	return []object{
		{"type": "field", "outboundTag": outboundTag(o.TCP), "network": "tcp"},
		{"type": "field", "outboundTag": outboundTag(o.UDP), "network": "udp"},
	}
}

var localNetworks = []string{
	"10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4",
}

func routing(o Options) object {
	rules := slices.Concat(shareRules(o), systemRules(), siteRules(o.Sites))
	direct := func(key string, values []string) {
		rules = append(rules, object{"type": "field", "outboundTag": tagDirect, key: values})
	}
	if len(o.DirectApps) > 0 {
		direct("process", o.DirectApps)
	}
	direct("ip", localNetworks) // принтеры, роутер и телевизор остаются доступны
	if o.BlockAds {             // раньше российских сайтов: в списке есть и их реклама
		rules = append(rules, adsRule())
	}
	for _, app := range o.Apps { // выбрано для программы целиком, поэтому раньше списка российских сайтов
		rules = append(rules, object{"type": "field", "outboundTag": outboundTag(app.Route), "process": []string{app.Path}})
	}
	if o.RussianDirect {
		direct("domain", []string{"ext:ru-site.dat:category-ru", "ext:ru-site.dat:tld-ru"})
		direct("ip", []string{"ext:ru-ip.dat:ru"})
	}
	return object{"domainStrategy": "AsIs", "rules": append(rules, restRules(o)...)}
}

func adsRule() object {
	return object{"type": "field", "outboundTag": tagAds, "domain": []string{"ext:ru-site.dat:category-ads-all"}}
}

func baseConfig(o Options) []byte {
	inbounds := []object{}
	if o.Tun {
		inbounds = append(inbounds, object{
			"tag": tagTun, "protocol": "tun", "settings": tunSettings(),
			// Из туннеля приходят только IP, а сервер и списки выбирают маршрут по домену
			"sniffing": object{
				"enabled": true, "destOverride": []string{"http", "tls", "quic"},
				"ipsExcluded": localNetworks, // router.lan знает только домашняя сеть, на сервере такого имени нет
			},
		})
	}
	config := object{
		"log":      object{"loglevel": "warning", "access": "none"},
		"inbounds": inbounds,
		"stats":    object{},
		"policy":   object{"system": object{"statsOutboundUplink": true, "statsOutboundDownlink": true}},
		// Первый выход — запасной для всего, что не попало в правила: пусть лучше не работает, чем утечёт
		"outbounds": []object{{"tag": tagBlock, "protocol": "blackhole"}, {"tag": tagDirect, "protocol": "freedom"}},
		"routing":   routing(o),
	}
	addSystemDNS(config)
	return marshal(config)
}

func outboundConfig(tag string, l *vless.Link) []byte {
	settings := object{"address": l.Host, "port": l.Port, "id": l.UUID, "encryption": l.Or("encryption", "none")}
	copyParam(settings, "flow", l, "flow")
	return marshal(object{"tag": tag, "protocol": "vless", "settings": settings, "streamSettings": streamSettings(l)})
}

// proxyConfig — то же для протоколов, которые есть в Xray кроме VLESS.
func proxyConfig(tag string, l *proxy.Link) []byte {
	settings := object{"address": l.Host, "port": l.Port}
	stream := streamSettings(&l.Link)
	protocol := l.Protocol
	switch protocol {
	case proxy.VMess:
		settings["id"], settings["security"] = l.UUID, "auto"
		if l.Method == "aes-128-gcm" || l.Method == "chacha20-poly1305" {
			settings["security"] = l.Method
		}
	case proxy.Trojan:
		settings["password"] = l.Password
	case proxy.Shadowsocks:
		settings["method"], settings["password"] = l.Method, l.Password
	case proxy.Hysteria2:
		protocol, settings["version"] = "hysteria", 2
		stream["network"], stream["hysteriaSettings"] = "hysteria", object{"version": 2, "auth": l.Password}
		tls := stream["tlsSettings"].(object)
		tls["alpn"] = []string{"h3"}
		delete(tls, "fingerprint") // у QUIC своя маскировка под Chrome
		masks := []object{}
		if password := l.Params["obfs-password"]; l.Params["obfs"] != "" {
			masks = append(masks, object{"type": "salamander", "settings": object{"password": password}})
		}
		if l.Ports != "" { // открывает сокеты сам, поэтому всегда последний
			masks = append(masks, object{"type": "udphop", "settings": object{"mode": "intervalRemote", "remotePorts": l.Ports}})
		}
		// Без ответа подключение бросаем быстрее, чем обычно: после смены сети оно уже мёртвое
		stream["finalmask"] = object{"udp": masks, "quicParams": object{"maxIdleTimeout": 15}}
	}
	return marshal(object{"tag": tag, "protocol": protocol, "settings": settings, "streamSettings": stream})
}

// streamSettings — транспорт и TLS: они у всех протоколов описаны одинаково.
func streamSettings(l *vless.Link) object {
	stream := object{"network": l.Network(), "security": l.Security()}

	switch l.Network() {
	case "ws", "httpupgrade":
		settings := object{"path": l.Or("path", "/")}
		copyParam(settings, "host", l, "host")
		stream[l.Network()+"Settings"] = settings
	case "xhttp":
		settings := object{"path": l.Or("path", "/")}
		copyParam(settings, "host", l, "host")
		copyParam(settings, "mode", l, "mode")
		var extra object
		if json.Unmarshal([]byte(l.Params["extra"]), &extra) == nil && extra != nil {
			settings["extra"] = extra
		}
		stream["xhttpSettings"] = settings
	case "grpc":
		settings := object{"multiMode": l.Params["mode"] == "multi"}
		copyParam(settings, "serviceName", l, "serviceName")
		copyParam(settings, "authority", l, "authority")
		stream["grpcSettings"] = settings
	case "raw":
		if l.Params["headerType"] == "http" {
			request := object{"path": []string{l.Or("path", "/")}}
			if host := l.Params["host"]; host != "" {
				request["headers"] = object{"Host": splitList(host)}
			}
			stream["rawSettings"] = object{"header": object{"type": "http", "request": request}}
		}
	}

	switch l.Security() {
	case "tls":
		tls := object{"serverName": l.Or("sni", l.Or("host", l.Host)), "fingerprint": l.Or("fp", "chrome")}
		if alpn := l.Params["alpn"]; alpn != "" {
			tls["alpn"] = splitList(alpn)
		}
		copyParam(tls, "pinnedPeerCertSha256", l, "pcs")
		copyParam(tls, "verifyPeerCertByName", l, "vcn")
		copyParam(tls, "echConfigList", l, "ech")
		stream["tlsSettings"] = tls
	case "reality":
		reality := object{
			"serverName": l.Params["sni"], "fingerprint": l.Or("fp", "chrome"), "publicKey": l.Params["pbk"],
			"shortId": l.Params["sid"], "spiderX": l.Params["spx"],
		}
		copyParam(reality, "mldsa65Verify", l, "pqv")
		stream["realitySettings"] = reality
	}
	return stream
}

func copyParam(to object, key string, l *vless.Link, param string) {
	if value := l.Params[param]; value != "" {
		to[key] = value
	}
}

func splitList(value string) []string {
	parts := strings.Split(value, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func marshal(value any) []byte {
	data, err := json.Marshal(value)
	if err != nil {
		panic(err) // в конфиге только строки, числа и списки
	}
	return data
}
