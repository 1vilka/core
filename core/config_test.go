package core

import (
	"bytes"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/infra/conf/serial"
	vlessout "github.com/xtls/xray-core/proxy/vless/outbound"

	"github.com/1vilka/core/vless"
)

func TestTunnelConfigIsAccepted(t *testing.T) {
	config, err := serial.DecodeJSONConfig(bytes.NewReader(baseConfig(Options{Tun: true, DirectApps: []string{`C:\Games\x\`, `D:\y.exe`}})))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.Build(); err != nil {
		t.Fatal(err)
	}
}

func TestEveryTransportIsAccepted(t *testing.T) {
	e, err := Start(Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	const key = "Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw"
	for _, params := range []string{
		"type=tcp&security=reality&pbk=" + key + "&fp=chrome&sni=www.samsung.com&sid=ab12&spx=%2F&flow=xtls-rprx-vision",
		"type=xhttp&security=reality&pbk=" + key + "&sni=a.com&sid=ab&path=%2Fx&mode=auto&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D",
		"type=ws&security=tls&sni=a.com&path=%2Fa&host=a.com&alpn=http%2F1.1",
		"type=grpc&security=tls&sni=a.com&serviceName=s&mode=multi", "type=httpupgrade&path=%2Fa&host=b",
		"type=tcp&headerType=http&host=a.com,b.com&path=%2F",
	} {
		if err := e.Use(vless.Parse("vless://" + id + "@127.0.0.1:1?" + params)); err != nil {
			t.Error(params, err)
		}
	}
}

// Xray запрещает такие ссылки при разборе JSON, но только для публичных адресов: с 127.0.0.1 этого не видно.
func TestUnencryptedPublicServerIsAccepted(t *testing.T) {
	for _, host := range []string{"203.0.113.7", "vpn.example.com", "[2001:db8::7]"} {
		for _, params := range []string{"type=ws&path=%2Fa", "type=tcp&security=none&encryption=none", "type=httpupgrade", "type=xhttp", "type=grpc"} {
			link := vless.Parse("vless://" + id + "@" + host + ":8880?" + params)
			config, err := buildOutbound("x", link)
			if err != nil {
				t.Error(host, params, err)
				continue
			}
			settings, err := config.ProxySettings.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			server := settings.(*vlessout.Config).Vnext
			if got := server.Address.AsAddress(); got.String() != xnet.ParseAddress(link.Host).String() || server.Port != 8880 {
				t.Error("подключится не туда:", got, server.Port)
			}
		}
	}
}
