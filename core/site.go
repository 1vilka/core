package core

import (
	"cmp"
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/idna"
)

// Site — правило пользователя для сайта. Важнее, чем списки российских сайтов и программы.
type Site struct {
	Address string `json:"address"` // «site.ru» вместе с поддоменами, IP, сеть или full:, keyword:, regexp:
	Route   string `json:"route"`   // direct, proxy, block или id сервера
}

// ValidRoute — встроенный ли это путь. Всё остальное — id сервера.
func ValidRoute(route string) bool {
	return route == tagDirect || route == tagProxy || route == tagBlock
}

// ParseSite приводит введённое к виду, который поймёт ядро: можно вставить и ссылку целиком.
// Ошибка здесь важна: с непонятным правилом ядро не запустится.
func ParseSite(text string) (string, error) {
	text = strings.TrimSpace(text)
	bad := errors.New("Не похоже на адрес сайта: " + text)
	if kind, value, ok := strings.Cut(text, ":"); ok {
		switch kind = strings.ToLower(kind); kind {
		case "regexp":
			if _, err := regexp.Compile(value); err != nil || value == "" {
				return "", errors.New("Ошибка в регулярном выражении: " + value)
			}
			return "regexp:" + value, nil
		case "keyword":
			if value = strings.ToLower(strings.TrimSpace(value)); value == "" || strings.ContainsAny(value, " /") {
				return "", bad
			}
			return "keyword:" + value, nil
		case "full":
			host, ok := domain(value)
			if !ok {
				return "", bad
			}
			return "full:" + host, nil
		case "domain":
			text = value
		}
	}
	if prefix, err := netip.ParsePrefix(text); err == nil {
		return prefix.Masked().String(), nil
	}
	if network.MatchString(text) {
		return "", bad // с опечаткой: страницей сайта это не бывает
	}
	if !strings.Contains(text, "://") {
		if address, err := netip.ParseAddr(text); err == nil {
			return address.String(), nil
		}
		text = "https://" + text
	}
	link, err := url.Parse(text)
	if err != nil {
		return "", bad
	}
	if address, err := netip.ParseAddr(link.Hostname()); err == nil {
		return address.String(), nil
	}
	host, ok := domain(link.Hostname())
	if !ok {
		return "", bad
	}
	// Вставили ссылку с www — имеют в виду весь сайт. Только www можно указать через full:
	if site := strings.TrimPrefix(host, "www."); strings.Contains(site, ".") {
		host = site
	}
	return host, nil
}

var network = regexp.MustCompile(`^[\d.]+/\d+$`)

func domain(host string) (string, bool) {
	host = strings.Trim(strings.TrimPrefix(strings.TrimSpace(host), "*"), ".")
	host, err := idna.Lookup.ToASCII(host) // почта.рф → xn--…: в запросах кириллицы нет
	return host, err == nil && host != "" && !strings.Contains(host, "..")
}

// ParseSites разбирает несколько адресов: по одному в строке или через запятую.
func ParseSites(text string) ([]string, error) {
	var addresses []string
	for _, line := range strings.Split(text, "\n") {
		parts := []string{line}
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "regexp:") { // в выражении запятая своя
			parts = strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ';' })
		}
		for _, part := range parts {
			if strings.TrimSpace(part) == "" {
				continue
			}
			address, err := ParseSite(part)
			if err != nil {
				return nil, err
			}
			addresses = append(addresses, address)
		}
	}
	if len(addresses) == 0 {
		return nil, errors.New("Введите адрес сайта")
	}
	return addresses, nil
}

// siteRules: точное правило побеждает общее, поэтому mail.site.ru стоит раньше site.ru.
func siteRules(sites []Site) []object {
	sorted := slices.Clone(sites)
	slices.SortStableFunc(sorted, func(a, b Site) int { return cmp.Compare(weight(b.Address), weight(a.Address)) })
	rules := []object{}
	for _, site := range sorted {
		rule := object{"type": "field", "outboundTag": outboundTag(site.Route)}
		if isIP(site.Address) {
			rule["ip"] = []string{site.Address}
		} else if strings.Contains(site.Address, ":") {
			rule["domain"] = []string{site.Address}
		} else {
			rule["domain"] = []string{"domain:" + site.Address}
		}
		rules = append(rules, rule)
	}
	return rules
}

func isIP(address string) bool {
	if _, err := netip.ParsePrefix(address); err == nil {
		return true
	}
	_, err := netip.ParseAddr(address)
	return err == nil
}

func weight(address string) int {
	if prefix, err := netip.ParsePrefix(address); err == nil {
		return prefix.Bits()
	}
	switch {
	case isIP(address):
		return 128
	case strings.HasPrefix(address, "full:"):
		return 1000
	case strings.HasPrefix(address, "keyword:"), strings.HasPrefix(address, "regexp:"):
		return 0
	}
	return len(address)
}
