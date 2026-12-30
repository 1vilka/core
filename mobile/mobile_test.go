package mobile

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	xray "github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
)

const id = "11111111-1111-4111-8111-111111111111"

func vlessServer(t *testing.T) string {
	probe := httptest.NewServer(nil)
	port := probe.Listener.Addr().String()[len("127.0.0.1:"):]
	probe.Close()
	instance, err := xray.StartInstance("json", fmt.Appendf(nil, `{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%s,
		"protocol":"vless","settings":{"clients":[{"id":"%s"}],"decryption":"none"}}],
		"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]}`, port, id))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
	return "vless://" + id + "@127.0.0.1:" + port + "?type=tcp"
}

func start(t *testing.T, options string) *Core {
	c, err := NewCore(options, -1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestMeasureAndTraffic(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer site.Close()
	uri := vlessServer(t)
	c := start(t, `{"russianDirect":false,"sites":[{"address":"a.ru","route":"own/1"}],"udp":"own/1"}`)
	for _, err := range []error{c.Use("main", uri), c.Route("own/1", uri), c.Route("own/1", ""), c.SetRules(`{"tcp":"own/2"}`)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if took, err := c.Measure("main", uri, site.URL, 4000); err != nil || took < 1 {
		t.Fatal(took, err)
	}
	var got traffic
	if err := json.Unmarshal([]byte(c.Traffic()), &got); err != nil || got.Servers["main"] == 0 {
		t.Error(got, err)
	}
	if c.Use("x", "мусор") == nil {
		t.Error("непонятная ссылка принята")
	}
}

func TestProxyNeedsPassword(t *testing.T) {
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer site.Close()
	p, err := start(t, "{}").Proxy(vlessServer(t))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	get := func(user *url.Userinfo) error {
		transport := site.Client().Transport.(*http.Transport).Clone()
		transport.Proxy = http.ProxyURL(&url.URL{Scheme: "http", User: user, Host: fmt.Sprint("127.0.0.1:", p.Port)})
		defer transport.CloseIdleConnections()
		response, err := (&http.Client{Transport: transport}).Get(site.URL)
		if err == nil {
			response.Body.Close()
		}
		return err
	}
	if err := get(url.UserPassword(p.User, p.Password)); err != nil {
		t.Error(err)
	}
	if get(nil) == nil || get(url.UserPassword(p.User, "x")) == nil {
		t.Error("пустил без пароля")
	}
}

func TestParseOwn(t *testing.T) {
	text, err := ParseOwn("vless://" + id + "@a:1?type=tcp#Дом\nvless://" + id + "@b:2")
	var found []struct{ ID, Name, URI string }
	if err != nil || json.Unmarshal([]byte(text), &found) != nil || len(found) != 2 || found[0].Name != "Дом" || found[1].Name != "b" {
		t.Fatal(text, err)
	}
	if !strings.HasPrefix(found[0].ID, "own/") {
		t.Error(found[0].ID)
	}
	for _, bad := range []string{"", "vmess://abc", "vless://id@host", "vless://" + id + "@a:1?security=reality&pbk=short"} {
		if _, err := ParseOwn(bad); err == nil {
			t.Error("принято:", bad)
		}
	}
}
