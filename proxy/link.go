// Package proxy разбирает ссылки всех протоколов, кроме vless://: VMess, Trojan, Shadowsocks, Hysteria2, TUIC и AnyTLS.
package proxy

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/1vilka/core/vless"
)

const (
	VMess       = "vmess"
	Trojan      = "trojan"
	Shadowsocks = "shadowsocks"
	Hysteria2   = "hysteria2"
	TUIC        = "tuic"
	AnyTLS      = "anytls"
)

// Link — сервер и способ к нему подключиться. Транспорт и TLS описаны теми же параметрами, что в ссылках vless://.
type Link struct {
	vless.Link // UUID — только у VMess и TUIC
	Protocol   string
	Password   string
	Method     string // шифр Shadowsocks и VMess
	Ports      string // Hysteria2: порты, между которыми прыгает подключение; пусто — порт один
}

var schemes = map[string]func(string) (*Link, error){
	"vmess": parseVMess, "trojan": parseTrojan, "ss": parseShadowsocks,
	"hysteria2": parseHysteria2, "hy2": parseHysteria2, "tuic": parseTUIC, "anytls": parseAnyTLS,
}

var names = map[string]string{
	VMess: "VMess", Trojan: "Trojan", Shadowsocks: "Shadowsocks", Hysteria2: "Hysteria2", TUIC: "TUIC", AnyTLS: "AnyTLS",
}

var errDamaged = errors.New("Ссылка повреждена или скопирована не целиком")

func scheme(text string) string {
	name, _, ok := strings.Cut(strings.TrimSpace(text), "://")
	if !ok {
		return ""
	}
	return strings.ToLower(name)
}

// Looks — похоже ли это на ссылку одного из этих протоколов, пусть и испорченную.
func Looks(text string) bool { return schemes[scheme(text)] != nil }

// Parse разбирает ссылку. Текст ошибки можно показать человеку.
func Parse(uri string) (*Link, error) {
	parse := schemes[scheme(uri)]
	if parse == nil {
		return nil, errors.New("Такие ссылки программа не понимает")
	}
	link, err := parse(strings.TrimSpace(uri))
	if err != nil {
		return nil, err
	}
	if !link.Supported() {
		return nil, fmt.Errorf("%s через «%s» и «%s» программа не поддерживает", link.Kind(), link.Network(), link.Security())
	}
	return link, nil
}

// Kind — название протокола для человека.
func (l *Link) Kind() string { return names[l.Protocol] }

// Identity — то же, что у vless, но с протоколом и паролем.
func (l *Link) Identity() string {
	return strings.Join([]string{l.Protocol, l.Method, l.Password, l.Ports, l.Link.Identity()}, "|")
}

// split — общее для ссылок обычного вида. defaultPort 0 — порт обязателен.
func split(uri string, defaultPort int) (*Link, vless.Parts, error) {
	parts, ok := vless.Split(uri, scheme(uri))
	if !ok {
		return nil, parts, errDamaged
	}
	port := defaultPort
	if parts.Port != "" || defaultPort == 0 {
		var err error
		if port, err = parsePort(parts.Port); err != nil {
			return nil, parts, err
		}
	}
	return &Link{Link: vless.Link{Host: parts.Host, Port: port, Name: parts.Name, Params: parts.Params}}, parts, nil
}

func parsePort(text string) (int, error) {
	port, err := strconv.ParseUint(text, 10, 16)
	if err != nil || port == 0 {
		return 0, errDamaged
	}
	return int(port), nil
}

func parseTrojan(uri string) (*Link, error) {
	link, parts, err := split(uri, 443)
	if err != nil || parts.User == "" {
		return nil, errDamaged
	}
	link.Protocol, link.Password = Trojan, parts.User
	link.rename("sni", "peer")
	link.setDefault("security", "tls")
	return link, nil
}

func parseAnyTLS(uri string) (*Link, error) {
	link, parts, err := split(uri, 443)
	if err != nil || parts.User == "" {
		return nil, errDamaged
	}
	link.Protocol, link.Password = AnyTLS, parts.User
	link.rename("sni", "peer")
	if link.setDefault("security", "tls"); link.Security() != "tls" || link.Network() != "raw" {
		return nil, errors.New("AnyTLS программа поддерживает только с обычным TLS")
	}
	return link, nil
}

func parseTUIC(uri string) (*Link, error) {
	link, parts, err := split(uri, 443)
	if err != nil {
		return nil, err
	}
	id, password, _ := strings.Cut(parts.User, ":")
	if !uuidFormat.MatchString(id) || password == "" {
		return nil, errDamaged
	}
	link.Protocol, link.UUID, link.Password = TUIC, id, password
	link.rename("congestion_control", "congestion-control")
	link.rename("udp_relay_mode", "udp-relay-mode")
	switch link.Params["congestion_control"] {
	case "", "cubic", "new_reno", "bbr":
	default:
		return nil, errDamaged
	}
	link.Params["security"] = "tls"
	return link, nil
}

var (
	uuidFormat = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	hopFormat  = regexp.MustCompile(`^\d+(-\d+)?(,\d+(-\d+)?)*$`)
)

func parseHysteria2(uri string) (*Link, error) {
	parts, ok := vless.Split(uri, scheme(uri))
	if !ok {
		return nil, errDamaged
	}
	link := &Link{Link: vless.Link{Host: parts.Host, Port: 443, Name: parts.Name, Params: parts.Params}, Protocol: Hysteria2, Password: parts.User}
	ports := parts.Port
	if hop := link.Params["mport"]; hop != "" { // так список портов пишут 3x-ui и v2rayN: сам порт остаётся на месте
		ports = strings.Trim(ports+","+hop, ",")
		delete(link.Params, "mport")
	}
	if ports != "" {
		if !hopFormat.MatchString(ports) {
			return nil, errDamaged
		}
		for _, part := range strings.Split(ports, ",") {
			from, to, ranged := strings.Cut(part, "-")
			low, err := parsePort(from)
			if err != nil {
				return nil, err
			}
			if ranged {
				if high, err := parsePort(to); err != nil || high < low {
					return nil, errDamaged
				}
			}
		}
		first, _, _ := strings.Cut(ports, ",")
		first, _, _ = strings.Cut(first, "-")
		link.Port, _ = parsePort(first)
		if strings.ContainsAny(ports, ",-") {
			link.Ports = ports
		}
	}
	link.rename("pcs", "pinSHA256")
	switch link.Params["obfs"] {
	case "", "none":
		delete(link.Params, "obfs")
	case "salamander":
		if link.Params["obfs-password"] == "" {
			return nil, errDamaged
		}
	default:
		return nil, errors.New("Hysteria2 с такой маскировкой программа не поддерживает: " + link.Params["obfs"])
	}
	link.Params["security"] = "tls"
	return link, nil
}

var shadowsocksMethods = []string{
	"aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "chacha20-ietf-poly1305", "xchacha20-poly1305", "xchacha20-ietf-poly1305",
	"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
}

func parseShadowsocks(uri string) (*Link, error) {
	// В старых ссылках закодировано всё целиком: ss://base64(шифр:пароль@сервер:порт)#название
	body, name, _ := strings.Cut(uri[len("ss://"):], "#")
	if !strings.Contains(body, "@") {
		plain, ok := decode64(body)
		if !ok {
			return nil, errDamaged
		}
		at := strings.LastIndex(plain, "@")
		if at < 0 {
			return nil, errDamaged
		}
		uri = "ss://" + base64.RawURLEncoding.EncodeToString([]byte(plain[:at])) + plain[at:] + "#" + name
	}
	link, parts, err := split(uri, 0)
	if err != nil {
		return nil, err
	}
	user := parts.User
	if !strings.Contains(user, ":") {
		plain, ok := decode64(user)
		if !ok {
			return nil, errDamaged
		}
		user = plain
	}
	method, password, _ := strings.Cut(user, ":")
	link.Protocol, link.Method, link.Password = Shadowsocks, strings.ToLower(method), password
	if password == "" {
		return nil, errDamaged
	}
	if !slices.Contains(shadowsocksMethods, link.Method) {
		return nil, fmt.Errorf("Шифр Shadowsocks «%s» устарел или неизвестен, программа его не поддерживает", method)
	}
	if plugin := link.Params["plugin"]; plugin != "" {
		plugin, _, _ = strings.Cut(plugin, ";")
		return nil, fmt.Errorf("Shadowsocks с плагином «%s» программа не поддерживает", plugin)
	}
	return link, nil
}

// text — строка или число: порт в ссылках VMess пишут и так и так.
type text string

func (t *text) UnmarshalJSON(data []byte) error {
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	switch value := value.(type) {
	case string:
		*t = text(value)
	case float64:
		*t = text(strconv.FormatFloat(value, 'f', -1, 64))
	case bool:
		*t = text(strconv.FormatBool(value))
	}
	return nil
}

func parseVMess(uri string) (*Link, error) {
	plain, ok := decode64(uri[len("vmess://"):])
	if !ok || !strings.HasPrefix(strings.TrimSpace(plain), "{") {
		return parseVMessURI(uri)
	}
	fields := map[string]text{}
	if json.Unmarshal([]byte(plain), &fields) != nil {
		return nil, errDamaged
	}
	get := func(key string) string { return strings.TrimSpace(string(fields[key])) }
	port, err := parsePort(get("port"))
	if err != nil || get("add") == "" || !uuidFormat.MatchString(get("id")) {
		return nil, errDamaged
	}
	link := &Link{Protocol: VMess, Method: get("scy"), Link: vless.Link{
		UUID: get("id"), Host: strings.Trim(get("add"), "[]"), Port: port, Name: get("ps"), Params: map[string]string{},
	}}
	set := func(param, value string) {
		if value != "" {
			link.Params[param] = value
		}
	}
	set("type", get("net"))
	set("security", get("tls"))
	set("host", get("host"))
	for _, key := range []string{"sni", "alpn", "fp", "pcs", "vcn", "ech"} {
		set(key, get(key))
	}
	switch link.Network() {
	case "grpc":
		set("serviceName", get("path"))
		set("authority", get("host"))
		set("mode", get("type"))
	case "xhttp":
		set("path", get("path"))
		set("mode", get("type"))
	default:
		set("path", get("path"))
		set("headerType", get("type"))
	}
	return link, nil
}

// parseVMessURI — VMess в том же виде, что vless://.
func parseVMessURI(uri string) (*Link, error) {
	link, parts, err := split(uri, 0)
	if err != nil {
		return nil, err
	}
	if !uuidFormat.MatchString(parts.User) {
		return nil, errDamaged
	}
	link.Protocol, link.UUID, link.Method = VMess, parts.User, link.Params["encryption"]
	delete(link.Params, "encryption")
	return link, nil
}

// decode64 понимает оба алфавита base64, с дополнением и без.
func decode64(text string) (string, bool) {
	text = strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(strings.TrimSpace(vless.Decode(text)), "="))
	data, err := base64.RawStdEncoding.DecodeString(text)
	return string(data), err == nil && len(data) > 0
}

// rename приводит параметр к имени, которое ждёт остальная программа.
func (l *Link) rename(to, from string) {
	if value := l.Params[from]; value != "" {
		l.setDefault(to, value)
	}
	delete(l.Params, from)
}

func (l *Link) setDefault(param, value string) {
	if l.Params[param] == "" {
		l.Params[param] = value
	}
}
