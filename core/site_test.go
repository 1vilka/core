package core

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

func TestParseSite(t *testing.T) {
	for text, want := range map[string]string{
		" Example.com ": "example.com", "https://www.site.ru/a?b=c": "site.ru", "www.ru": "www.ru", "full:www.a.ru": "full:www.a.ru", "*.site.ru": "site.ru", "site.ru:8080/x": "site.ru",
		"почта.рф": "xn--80a1acny.xn--p1ai", "domain:a.b": "a.b", "full:A.b": "full:a.b", "keyword:Tube": "keyword:tube", "ru": "ru",
		`regexp:^ad\d+\.`: `regexp:^ad\d+\.`, "1.2.3.4": "1.2.3.4", "1.2.3.4/8": "1.0.0.0/8", "2001:db8::1": "2001:db8::1",
	} {
		if got, err := ParseSite(text); err != nil || got != want {
			t.Errorf("%q: %q %v", text, got, err)
		}
	}
	for _, text := range []string{"", "  ", "два слова", "regexp:(", "keyword:", "full:", "https://", "*", "a..b", "1.2.3.4/40"} {
		if got, err := ParseSite(text); err == nil {
			t.Errorf("%q принято как %q", text, got)
		}
	}
}

func TestParseSites(t *testing.T) {
	got, err := ParseSites("a.ru, b.ru;\r\nregexp:^x{1,3}$\r\n\r\n")
	if want := []string{"a.ru", "b.ru", "regexp:^x{1,3}$"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("%q %v", got, err)
	}
	if _, err := ParseSites("a.ru, два слова"); err == nil {
		t.Error("ошибка в списке не замечена")
	}
}

// Правила меняются на работающем ядре, без нового туннеля.
func TestSiteRules(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer site.Close()
	port := site.Listener.Addr().(*net.TCPAddr).Port
	link, _ := server(t, "raw")
	e, err := Start(Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if err := e.Use(link); err != nil {
		t.Fatal(err)
	}
	// Возвращает, каким путём прошёл запрос
	path := func(host string) string {
		before := e.Received()
		conn, err := through(e, fmt.Sprintf("%s:%d", host, port))
		if err != nil {
			return "block"
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		fmt.Fprint(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		if _, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil {
			return "block"
		}
		if e.Received() == before {
			return "direct"
		}
		return "proxy"
	}
	check := func(sites []Site, want map[string]string) {
		t.Helper()
		if err := e.SetRules(Options{Sites: sites}); err != nil {
			t.Fatal(err)
		}
		for host, route := range want {
			if got := path(host); got != route {
				t.Errorf("%v: %s пошёл как %s, а не %s", sites, host, got, route)
			}
		}
	}
	check(nil, map[string]string{"localhost": "proxy", "127.0.0.1": "proxy"})
	check([]Site{{"localhost", "direct"}}, map[string]string{"localhost": "direct", "127.0.0.1": "proxy"})
	check([]Site{{"localhost", "block"}, {"127.0.0.0/8", "direct"}}, map[string]string{"localhost": "block", "127.0.0.1": "direct"})
	check([]Site{{"keyword:local", "block"}, {"full:localhost", "proxy"}, {"127.0.0.0/8", "direct"}, {"127.0.0.1", "block"}},
		map[string]string{"localhost": "proxy", "127.0.0.1": "block"})
	check(nil, map[string]string{"localhost": "proxy"})
}
