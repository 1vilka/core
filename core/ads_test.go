package core

import (
	"slices"
	"testing"
)

// Порядок: правило пользователя сильнее списка рекламы, программы без VPN список не трогает, а российскую рекламу блокирует.
func TestAdsOrder(t *testing.T) {
	find := func(o Options, key, value string) int {
		return slices.IndexFunc(routing(o)["rules"].([]object), func(rule object) bool {
			values, _ := rule[key].([]string)
			from, _ := rule["inboundTag"].([]string)
			return !slices.Contains(from, tagShare) && slices.Contains(values, value)
		})
	}
	const ads = "ext:ru-site.dat:category-ads-all"
	all := Options{BlockAds: true, RussianDirect: true, DirectApps: []string{"/app"}, Sites: []Site{{"mc.yandex.ru", tagProxy}}}
	order := []int{find(all, "domain", "domain:mc.yandex.ru"), find(all, "process", "/app"), find(all, "domain", ads),
		find(all, "domain", "ext:ru-site.dat:category-ru")}
	if order[0] < 0 || !slices.IsSorted(order) {
		t.Error(order)
	}
	if find(Options{RussianDirect: true}, "domain", ads) >= 0 {
		t.Error("реклама блокируется, хотя выключено")
	}
}
