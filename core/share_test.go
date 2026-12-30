package core

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// Приставка подключается к прокси: интернет ей доступен только через сервер, этот компьютер и домашняя сеть — нет.
func TestShare(t *testing.T) {
	name, err := os.Hostname() // имя, которое ведёт на эту же машину: сервер стоит здесь же и сайт откроет
	if err != nil {
		t.Skip(err)
	}
	name = strings.ToLower(name)
	e, err := Start(Options{Sites: []Site{{"full:" + name, tagDirect}, {"bad.test", tagBlock}}})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	e.sharePort = freePort(t)
	link, _ := server(t, "raw")
	if err := e.Use(link); err != nil {
		t.Fatal(err)
	}
	site, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer site.Close()
	go http.Serve(site, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "secret") }))
	port := site.Addr().(*net.TCPAddr).Port

	// Ответ сайта через прокси; пусто — не открылся
	open := func(host string) string {
		conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", e.sharePort))
		if err != nil {
			return ""
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(time.Second))
		fmt.Fprintf(conn, "CONNECT %s:%d HTTP/1.1\r\nHost: %s\r\n\r\n", host, port, host)
		reader := bufio.NewReader(conn)
		if line, _ := reader.ReadString('\n'); !strings.Contains(line, "200") {
			return ""
		}
		reader.ReadString('\n')
		fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
		answer, _ := io.ReadAll(reader)
		return string(answer)
	}
	if open("127.0.0.1") != "" {
		t.Error("прокси работает, пока его не включили")
	}
	if err := e.Share(true); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"127.0.0.1", "localhost", "0.0.0.0", "192.168.0.1", "bad.test"} {
		if strings.Contains(open(host), "secret") {
			t.Error("открылось", host)
		}
	}
	if !strings.Contains(open(name), "secret") {
		t.Error("сайт не открылся")
	}
	if servers, direct := e.Traffic(); len(servers) != 1 || direct != 0 {
		t.Error("пошло мимо VPN", servers, direct)
	}
	if err := e.Share(false); err != nil {
		t.Fatal(err)
	}
	if conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", e.sharePort)); err == nil {
		conn.Close()
		t.Error("прокси не закрылся")
	}

	// Порт занят: понятная ошибка, и после освобождения всё включается
	busy, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", e.sharePort))
	if err != nil {
		t.Fatal(err)
	}
	if e.Share(true) == nil {
		t.Error("порт занят, а ошибки нет")
	}
	busy.Close()
	if err := e.Share(true); err != nil {
		t.Error(err)
	}
}

func TestAdsAreCounted(t *testing.T) {
	e, err := Start(Options{Sites: []Site{{"bad.test", tagBlock}, {"ad.test", tagAds}}})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	open := func(host string) {
		t.Helper()
		conn, err := through(e, host+":443")
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		start := time.Now()
		if data, _ := io.ReadAll(conn); len(data) > 0 || time.Since(start) > time.Second {
			t.Error(host, "не оборвался сразу")
		}
	}
	open("bad.test") // запретил сам человек, это не реклама
	open("ad.test")
	open("ad.test")
	if got := e.Blocked(); got != 2 {
		t.Error("посчитано", got)
	}
}
