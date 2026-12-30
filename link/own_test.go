package link

import (
	"strings"
	"testing"
)

const (
	id   = "11111111-1111-4111-8111-111111111111"
	key  = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	conf = "[Interface]\nPrivateKey = " + key + "\nAddress = 10.8.0.2/32\nJc = 4\nJmin = 40\nJmax = 70\n\n[Peer]\nPublicKey = " + key + "\nEndpoint = vpn.example:51820\n"
)

func TestParseOwn(t *testing.T) {
	found, err := ParseOwn("\n vless://" + id + "@a:1?type=tcp \r\n# Дом\n" + conf + "vless://" + id + "@b:2?type=ws&path=%2F&spx=1#Дача\n" + conf)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, own := range found {
		names = append(names, own.Name)
		if !strings.HasPrefix(own.ID, OwnPrefix) || Parse(own.URI) == nil {
			t.Error("не сохранить:", own)
		}
	}
	if strings.Join(names, ",") != "a,Дом,Дача,vpn.example" {
		t.Error(names)
	}
	if found[1].ID != found[3].ID { // от названия id не зависит
		t.Error("один и тот же сервер получил разные id")
	}
	again, _ := ParseOwn("vless://" + id + "@b:2?path=%2F&type=ws&spx=2#Другое")
	if again[0].ID != found[2].ID {
		t.Error("ссылку выдали заново, а id сменился")
	}
}

func TestBrokenIsExplained(t *testing.T) {
	for _, text := range []string{"", "vmess://abc", "https://site.ru/sub", "vless://id@host", "vpn://мусор", "[Interface]\nPrivateKey = x"} {
		if _, err := ParseOwn(text); err == nil || err.Error() == "" {
			t.Error("принято:", text)
		}
	}
}
