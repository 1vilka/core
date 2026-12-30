package core

import (
	"encoding/json"
	"slices"

	xray "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
)

// SharePort — порт прокси для приставки, телевизора и телефонов в домашней сети.
const SharePort = 7380

const tagShare = "share"

// shareRules: пароля нет, приставки его не умеют, поэтому пускаем только из домашней сети и только в интернет через VPN.
// Напрямую нельзя ничего: иначе через нас открывались бы службы этого компьютера и роутер.
func shareRules(o Options) []object {
	home := slices.Concat(localNetworks, []string{"127.0.0.0/8"})
	rules := []object{
		{"outboundTag": tagBlock, "ip": slices.Concat(home, []string{"0.0.0.0/8", "::/127", "fc00::/7", "fe80::/10"})},
		{"outboundTag": tagBlock, "domain": []string{"domain:localhost"}},
	}
	for _, rule := range siteRules(o.Sites) {
		if rule["outboundTag"] == tagDirect {
			rule["outboundTag"] = tagProxy
		}
		rules = append(rules, rule)
	}
	if o.BlockAds {
		rules = append(rules, adsRule())
	}
	rules = append(rules, restRules(o)...)
	for _, rule := range rules {
		rule["type"], rule["inboundTag"], rule["source"] = "field", []string{tagShare}, home
	}
	return append(rules, object{"type": "field", "inboundTag": []string{tagShare}, "outboundTag": tagBlock, "network": "tcp,udp"})
}

// Share открывает или закрывает прокси для домашней сети, не трогая туннель.
func (e *Engine) Share(on bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.shared == on {
		return nil
	}
	if on {
		var detour conf.InboundDetourConfig
		if err := json.Unmarshal(marshal(object{
			"tag": tagShare, "listen": "0.0.0.0", "port": e.sharePort, "protocol": "mixed", "settings": object{"auth": "noauth", "udp": false},
			"sniffing": object{"enabled": true, "destOverride": []string{"http", "tls"}, "ipsExcluded": localNetworks},
		}), &detour); err != nil {
			return err
		}
		config, err := detour.Build()
		if err != nil {
			return err
		}
		if err := xray.AddInboundHandler(e.instance, config); err != nil {
			e.instance.Inbound.RemoveHandler(e.instance.Ctx, tagShare) // порт занят, но вход уже записан
			return err
		}
	} else if err := e.instance.Inbound.RemoveHandler(e.instance.Ctx, tagShare); err != nil {
		return err
	}
	e.shared = on
	return nil
}
