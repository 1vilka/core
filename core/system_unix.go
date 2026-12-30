//go:build !windows && !android && !ios

package core

const tagDNS = "dns"

func tunSettings() object {
	return object{
		"name": TunName, "mtu": 1500,
		"gateway":                []string{"10.111.222.1/30"},
		"autoSystemRoutingTable": tunRoutes,
	}
}

// Систему не заставить спрашивать только наш DNS, поэтому на любой запрос, даже к роутеру, отвечает ядро, а само
// спрашивает через сервер.
func systemRules() []object {
	return []object{{"type": "field", "inboundTag": []string{tagTun}, "port": 53, "outboundTag": tagDNS}}
}

func addSystemDNS(config object) {
	config["dns"] = object{"servers": []string{"1.1.1.1", "8.8.8.8"}, "queryStrategy": "UseIPv4", "tag": "dns-queries"}
	config["outbounds"] = append(config["outbounds"].([]object), object{"tag": tagDNS, "protocol": "dns"})
}
