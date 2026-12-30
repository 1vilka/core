package vless

import "testing"

const id = "b831381d-6324-4d53-ad4f-8cda48b30811"

func TestReissuedLinkIsTheSameServer(t *testing.T) {
	link := func(host, params, name string) string {
		return Parse("vless://id@" + host + ":443?type=tcp&security=reality&pbk=key&" + params + "#" + name).Identity()
	}
	if link("host", "sid=aa&spx=%2Fabc&sni=a.com", "A") != link("host", "sid=bb&spx=%2Fxyz&sni=b.com", "A-40GB") {
		t.Error("перевыпущенная ссылка считается другим сервером")
	}
	if link("host", "sid=aa", "A") == link("other", "sid=aa", "A") {
		t.Error("разные адреса считаются одним сервером")
	}
	if link("host", "sid=aa", "A") == link("host", "sid=aa&flow=xtls-rprx-vision", "A") {
		t.Error("смена flow не замечена")
	}
}

func TestParse(t *testing.T) {
	l := Parse("vless://" + id + "@[2001:db8::1]:8880?type=ws&path=%2Fa%2Bb%3Fed%3D2048&host=x+y#RU-1%20%D0%B0%D0%BD%D0%BD%D0%B0")
	if l.Host != "2001:db8::1" || l.Port != 8880 || l.Name != "RU-1 анна" || l.Params["path"] != "/a+b?ed=2048" ||
		l.Params["host"] != "x+y" || l.Network() != "ws" || l.Security() != "none" {
		t.Errorf("%+v", l)
	}
}

func TestBrokenAndForeignLinksAreSkipped(t *testing.T) {
	for _, uri := range []string{"", "vmess://abc", "vless://", "vless://" + id + "@host", "vless://" + id + "@host:0",
		"vless://host:443", "vless://" + id + "@host:99999", "vless://" + id + "@host:443?type=quic",
		"vless://" + id + "@host:443?security=xtls"} {
		if Parse(uri) != nil {
			t.Error(uri)
		}
	}
}
