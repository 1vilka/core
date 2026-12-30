package link

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"

	"github.com/1vilka/core/amnezia"
	"github.com/1vilka/core/proxy"
	"github.com/1vilka/core/vless"
)

// OwnPrefix — с него начинаются id подключений, которые человек добавил сам.
const OwnPrefix = "own/"

var errDamaged = errors.New("Ссылка повреждена или скопирована не целиком")

// Own — подключение, которое человек добавил сам. URI — то, что нужно сохранить: без пароля от сервера, который бывает в ключе.
type Own struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Details string `json:"details"` // протокол
	URI     string `json:"uri"`
	Link    Link   `json:"-"`
}

// ParseOwn разбирает вставленное: ссылки по одной в строке, ключи vpn:// и файлы .conf из Amnezia целиком.
// Текст ошибки можно показать человеку.
func ParseOwn(text string) ([]Own, error) {
	var found []Own
	for _, part := range split(text) {
		own, err := parseOwn(part)
		if err != nil {
			return nil, err
		}
		if own.Name = strings.TrimSpace(own.Link.Title()); own.Name == "" {
			own.Name = own.Link.Address()
		}
		own.ID = OwnPrefix + fmt.Sprintf("%x", sha256.Sum256([]byte(own.Link.Identity())))[:16]
		found = append(found, own)
	}
	if len(found) == 0 {
		return nil, errors.New("Вставьте ссылку")
	}
	return found, nil
}

func parseOwn(text string) (Own, error) {
	if amnezia.Looks(text) {
		config, err := amnezia.Parse(text)
		if err != nil {
			return Own{}, err
		}
		details := "AmneziaWG"
		if config.Plain() {
			details = "WireGuard"
		}
		return Own{Link: config, Details: details, URI: config.String()}, nil
	}
	if proxy.Looks(text) {
		parsed, err := proxy.Parse(text)
		if err != nil {
			return Own{}, err
		}
		return Own{Link: parsed, Details: parsed.Kind(), URI: text}, nil
	}
	if parsed := vless.Parse(text); parsed != nil {
		return Own{Link: parsed, Details: "VLESS", URI: text}, nil
	}
	if strings.HasPrefix(strings.ToLower(text), "vless://") {
		return Own{}, errDamaged
	}
	return Own{}, errors.New("Подходят ссылки VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC и AnyTLS, ключи vpn:// и файлы .conf из Amnezia")
}

// split делит вставленное на подключения. Файл .conf занимает много строк, ссылка — одну.
func split(text string) []string {
	var parts, file []string
	inside := false // после [Interface]
	flush := func() {
		if len(file) > 0 {
			parts = append(parts, strings.Join(file, "\n"))
		}
		file, inside = nil, false
	}
	for _, line := range strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n") {
		line = strings.TrimSpace(line)
		lower := strings.ToLower(line)
		switch {
		case line == "":
		case strings.HasPrefix(lower, "vless://") || strings.HasPrefix(lower, "vpn://") || proxy.Looks(line):
			flush()
			parts = append(parts, line)
		case lower == "[interface]":
			if inside {
				flush()
			}
			file, inside = append(file, line), true
		case inside:
			file = append(file, line)
		case strings.HasPrefix(line, "#"): // название перед [Interface]
			file = []string{line}
		default:
			parts = append(parts, line)
		}
	}
	if !inside {
		file = nil
	}
	flush()
	return parts
}
