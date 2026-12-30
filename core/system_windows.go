package core

// TunName — имя адаптера. Программа меняет его на своё до запуска.
var TunName = "VPN"

func tunSettings() object {
	return object{
		"name": TunName, "desc": TunName, "mtu": 1500,
		"gateway":                []string{"10.111.222.1/30"},
		"dns":                    []string{"1.1.1.1", "8.8.8.8"},
		"autoSystemRoutingTable": []string{"0.0.0.0/0"},
		// Маршрута IPv6 в туннель нет, поэтому misconfigtun закрывает IPv6 целиком: он не утечёт мимо VPN.
		// dns не даёт Windows спрашивать адреса сайтов у провайдера.
		"autoSystemWfpBlockLeak": []string{"dns", "misconfigtun"},
	}
}

func systemRules() []object { return nil }

func addSystemDNS(object) {}
