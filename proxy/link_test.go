package proxy

import (
	"encoding/base64"
	"strings"
	"testing"
)

const id = "11111111-1111-4111-8111-111111111111"

func encode(text string) string { return base64.StdEncoding.EncodeToString([]byte(text)) }

func TestParse(t *testing.T) {
	for uri, want := range map[string]Link{
		"vmess://" + encode(`{"ps":"Дом","add":"a.com","port":"443","id":"`+id+`","aid":"0","scy":"auto","net":"grpc","path":"s","tls":"tls","sni":"b.com"}`): {
			Protocol: VMess, Method: "auto"},
		"trojan://p%40ss@a.com:443?peer=b.com#Дом":                   {Protocol: Trojan, Password: "p@ss"},
		"trojan://p:a:ss@a.com#Дом":                                  {Protocol: Trojan, Password: "p:a:ss"},
		"ss://" + encode("aes-128-gcm:p@ss:1") + "@a.com:443#Дом":    {Protocol: Shadowsocks, Method: "aes-128-gcm", Password: "p@ss:1"},
		"ss://" + encode("aes-256-gcm:p@ss@a.com:443") + "#Дом":      {Protocol: Shadowsocks, Method: "aes-256-gcm", Password: "p@ss"},
		"ss://2022-blake3-aes-128-gcm:QUE%3D:QkI%3D@a.com:443/?#Дом": {Protocol: Shadowsocks, Method: "2022-blake3-aes-128-gcm", Password: "QUE=:QkI="},
		"hysteria2://user:pass@a.com/?insecure=1&sni=b.com#Дом":      {Protocol: Hysteria2, Password: "user:pass"},
		"HY2://p@a.com:443,5000-6000?obfs=none#Дом":                  {Protocol: Hysteria2, Password: "p", Ports: "443,5000-6000"},
		"hy2://p@a.com:443?mport=5000-6000#Дом":                      {Protocol: Hysteria2, Password: "p", Ports: "443,5000-6000"},
		"tuic://" + id + ":p@a.com:443?congestion_control=bbr#Дом":   {Protocol: TUIC, Password: "p"},
		"tuic://" + id + "%3Ap@a.com:443?udp-relay-mode=quic#Дом":    {Protocol: TUIC, Password: "p"},
		"anytls://p@a.com/?sni=b.com&insecure=1#%D0%94%D0%BE%D0%BC":  {Protocol: AnyTLS, Password: "p"},
	} {
		got, err := Parse(" " + uri + "\r\n")
		if err != nil {
			t.Error(uri, err)
			continue
		}
		if got.Protocol != want.Protocol || got.Password != want.Password || got.Method != want.Method || got.Ports != want.Ports ||
			got.Host != "a.com" || got.Port != 443 || got.Name != "Дом" {
			t.Errorf("%s: %+v", uri, got)
		}
	}
}

func TestUnsupportedIsExplained(t *testing.T) {
	for uri, reason := range map[string]string{
		"vmess://" + encode(`{"add":"a","port":1,"id":"`+id+`","net":"kcp"}`): "kcp",
		"ss://" + encode("rc4-md5:p") + "@a:1":                                "rc4-md5",
		"ss://" + encode("aes-128-gcm:p") + "@a:1?plugin=obfs-local%3Bobfs":   "obfs-local",
		"hy2://p@a?obfs=unknown":                                              "unknown",
		"anytls://p@a?security=reality":                                       "TLS",
		"vmess://" + id + "@a":                                                "повреждена", "vmess://мусор": "повреждена", "trojan://a:1": "повреждена", "trojan://p@a:0": "повреждена",
		"ss://": "повреждена", "ss://p@a:1": "повреждена", "hy2://p@a:9-1": "повреждена", "hy2://p@a:x": "повреждена", "hy2://p@a?obfs=salamander": "повреждена",
		"tuic://x:p@a:1": "повреждена", "tuic://" + id + "@a:1": "повреждена", "anytls://a:1": "повреждена",
	} {
		if link, err := Parse(uri); err == nil || !strings.Contains(err.Error(), reason) {
			t.Error(uri, link, err)
		}
	}
}

func TestIdentity(t *testing.T) {
	parse := func(uri string) string {
		link, err := Parse(uri)
		if err != nil {
			t.Fatal(uri, err)
		}
		return link.Identity()
	}
	first := parse("trojan://p@a:1?sni=b&type=ws#Дом")
	if first != parse("trojan://p@a:1?type=ws&peer=b#Другое") {
		t.Error("название или порядок параметров меняют сервер")
	}
	for _, other := range []string{"trojan://q@a:1?sni=b&type=ws", "trojan://p@a:2?sni=b&type=ws", "anytls://p@a:1?sni=b"} {
		if first == parse(other) {
			t.Error("разные серверы не отличить:", other)
		}
	}
}
