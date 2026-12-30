//go:build android || ios

package core

// На телефоне туннель создаёт сама система и отдаёт готовым, маршруты и DNS тоже настраивает она.
func tunSettings() object { return object{"name": "xray0", "mtu": 1500} }

func systemRules() []object { return nil }

func addSystemDNS(object) {}
