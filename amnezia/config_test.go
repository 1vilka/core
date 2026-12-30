package amnezia

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

const (
	key1 = "QMCfXpvqdS7Y1W6d9V1Zl1Vj0mGv0o7X1WmYwq3Kf0E="
	key2 = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
	file = "[Interface]\r\nAddress = 10.8.1.2/32\r\nDNS = $PRIMARY_DNS, $SECONDARY_DNS\r\nPrivateKey = " + key1 + `
Jc = 4
Jmin = 10
Jmax = 50
S1 = 15
S2 = 116
S3 = 0
S4 = 9
H1 = 100-200
H2 = 1503123442
H3 = 300-400
H4 = 500-600
I1 = <b 0xc70000000108ce1b><r 16><t>
I2 =
[Peer]
PublicKey = ` + key2 + `
PresharedKey = ` + key2 + `
AllowedIPs = 8.8.8.8/32
Endpoint = vpn.example.com:39000
PersistentKeepalive = 25
`
)

func TestFile(t *testing.T) {
	c, err := Parse(strings.ReplaceAll(file, "$PRIMARY_DNS, $SECONDARY_DNS", "1.1.1.1, home.lan"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Host != "vpn.example.com" || c.Port != 39000 || c.KeepAlive != 25 || c.Plain() || c.Padding() != 9 || len(c.DNS) != 1 || c.MTU != defaultMTU {
		t.Errorf("%+v", c)
	}
	settings := c.Device(netip.MustParseAddrPort("1.2.3.4:39000"))
	for _, want := range []string{"jc=4\n", "s4=9\n", "h1=100-200\n", "i1=<b 0xc70000000108ce1b><r 16><t>\n", "endpoint=1.2.3.4:39000\n", "allowed_ip=0.0.0.0/0\n"} {
		if !strings.Contains(settings, want) {
			t.Error("нет", want)
		}
	}
	for _, extra := range []string{"s3=", "i2=", "8.8.8.8"} {
		if strings.Contains(settings, extra) {
			t.Error("лишнее", extra)
		}
	}
	c.Name = "Дом \n[Peer]"
	again, err := Parse(c.String())
	if err != nil || again.Name != "Дом [Peer]" || again.Identity() != c.Identity() {
		t.Error("после сохранения другое подключение:", err, again)
	}
}

func TestBadFiles(t *testing.T) {
	for what, text := range map[string]string{
		"без ключа":       strings.Replace(file, "PrivateKey", "Private", 1),
		"короткий ключ":   strings.Replace(file, key2, "abcd", 1),
		"без сервера":     strings.Replace(file, "Endpoint", "End", 1),
		"порт":            strings.Replace(file, "39000", "390000", 1),
		"два сервера":     file + "[Peer]\nPublicKey = " + key2,
		"заголовок":       strings.Replace(file, "H2 = 1503123442", "H2 = x", 1),
		"чужая настройка": strings.Replace(file, "<t>", "<t> private_key=1", 1),
		"Jmin > Jmax":     strings.Replace(file, "Jmin = 10", "Jmin = 60", 1),
	} {
		if c, err := Parse(text); err == nil {
			t.Error(what, c)
		}
	}
}

func seal(t *testing.T, value any, compress bool) string {
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if compress {
		var packed bytes.Buffer
		binary.Write(&packed, binary.BigEndian, uint32(len(data)))
		w := zlib.NewWriter(&packed)
		w.Write(data)
		w.Close()
		data = packed.Bytes()
	}
	return "vpn://" + base64.RawURLEncoding.EncodeToString(data)
}

func TestKey(t *testing.T) {
	last, _ := json.Marshal(map[string]any{"config": file, "hostName": "vpn.example.com"})
	value := map[string]any{
		"description": "Мой сервер", "dns1": "9.9.9.9", "dns2": "1.0.0.1", "defaultContainer": "amnezia-awg", "password": "секрет",
		"containers": []any{
			map[string]any{"container": "amnezia-openvpn", "openvpn": map[string]any{"last_config": "{}"}},
			map[string]any{"container": "amnezia-awg", "awg": map[string]any{"last_config": string(last)}},
		},
	}
	for _, compress := range []bool{true, false} {
		c, err := Parse(seal(t, value, compress))
		if err != nil {
			t.Fatal(err)
		}
		if c.Name != "Мой сервер" || len(c.DNS) != 2 || c.DNS[0].String() != "9.9.9.9" || strings.Contains(c.String(), "секрет") {
			t.Errorf("%+v", c)
		}
	}
	for text, want := range map[string]string{
		"vpn://": "повреждён", "vpn://%%%": "повреждён", "vpn://AAAAAAAAAA": "повреждён",
		seal(t, map[string]any{"api_config": map[string]any{}, "containers": []any{}}, true):            "подписки",
		seal(t, map[string]any{"containers": []any{map[string]any{"container": "amnezia-xray"}}}, true): "нет подключения AmneziaWG",
	} {
		if _, err := Parse(text); err == nil || !strings.Contains(err.Error(), want) {
			t.Error(want, err)
		}
	}
}
