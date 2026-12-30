// Package vless разбирает ссылки vless://.
package vless

import (
	"net/url"
	"slices"
	"strconv"
	"strings"
)

type Link struct {
	UUID   string
	Host   string
	Port   int
	Name   string
	Params map[string]string
}

// Parse возвращает nil, если ссылка не vless, испорчена или использует то, чего приложение не умеет.
func Parse(uri string) *Link {
	parts, ok := Split(uri, "vless")
	if !ok || parts.User == "" {
		return nil
	}
	port, err := strconv.ParseUint(parts.Port, 10, 16)
	if err != nil || port == 0 {
		return nil
	}
	link := &Link{UUID: parts.User, Host: parts.Host, Port: int(port), Name: parts.Name, Params: parts.Params}
	if !link.Supported() {
		return nil
	}
	return link
}

// Parts — ссылка вида схема://кто@сервер:порт?параметры#название. Port — как написан: бывает пустой или списком.
type Parts struct {
	User, Host, Port, Name string
	Params                 map[string]string
}

// Split делит ссылку на части. false — схема другая или нет адреса сервера.
func Split(uri, scheme string) (Parts, bool) {
	scheme += "://"
	uri = strings.TrimSpace(uri)
	if len(uri) < len(scheme) || !strings.EqualFold(uri[:len(scheme)], scheme) {
		return Parts{}, false
	}
	main, name, _ := strings.Cut(uri[len(scheme):], "#")
	authority, query, _ := strings.Cut(main, "?")
	authority = strings.TrimRight(authority, "/")

	at := strings.LastIndex(authority, "@")
	host, port := authority[at+1:], ""
	if colon := strings.LastIndex(host, ":"); colon > strings.LastIndex(host, "]") {
		host, port = host[:colon], host[colon+1:]
	}
	if host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"); host == "" {
		return Parts{}, false
	}
	params := map[string]string{}
	for _, pair := range strings.Split(query, "&") {
		if key, value, ok := strings.Cut(pair, "="); ok && value != "" {
			params[Decode(key)] = Decode(value)
		}
	}
	return Parts{User: Decode(authority[:max(at, 0)]), Host: host, Port: port, Name: Decode(name), Params: params}, true
}

// Supported — умеет ли приложение такой транспорт и такую защиту.
func (l *Link) Supported() bool {
	return slices.Contains([]string{"raw", "ws", "xhttp", "grpc", "httpupgrade"}, l.Network()) &&
		slices.Contains([]string{"none", "tls", "reality"}, l.Security())
}

func (l *Link) Title() string   { return l.Name }
func (l *Link) Address() string { return l.Host }

func (l *Link) Network() string {
	switch kind := l.Params["type"]; kind {
	case "", "tcp":
		return "raw"
	case "splithttp":
		return "xhttp"
	default:
		return kind
	}
}

func (l *Link) Security() string {
	return l.Or("security", "none")
}

func (l *Link) Or(param, fallback string) string {
	if value := l.Params[param]; value != "" {
		return value
	}
	return fallback
}

// Identity — ссылка без того, что 3x-ui меняет при каждой выдаче: случайных spx, sid и sni у Reality и названия.
// Иначе любое обновление списка выглядело бы как смена настроек и рвало соединение.
func (l *Link) Identity() string {
	stable := url.Values{}
	for key, value := range l.Params {
		if key == "spx" || l.Security() == "reality" && (key == "sid" || key == "sni") {
			continue
		}
		stable.Set(key, value)
	}
	return l.UUID + "@" + l.Host + ":" + strconv.Itoa(l.Port) + "?" + stable.Encode()
}

// Decode: «+» в ссылках — это плюс, а не пробел, PathUnescape его не трогает.
func Decode(value string) string {
	if decoded, err := url.PathUnescape(value); err == nil {
		return decoded
	}
	return value
}
