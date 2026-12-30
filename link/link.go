// Package link — подключение к серверу, каким бы протоколом оно ни было: ссылка или конфигурация Amnezia.
package link

import (
	"github.com/1vilka/core/amnezia"
	"github.com/1vilka/core/proxy"
	"github.com/1vilka/core/vless"
)

type Link interface {
	Identity() string // одинакова у одного и того же сервера, даже если ссылку выдали заново
	Title() string    // название из самой ссылки; пусто — его нет
	Address() string
}

// Parse возвращает nil, если такого подключения программа не понимает.
func Parse(uri string) Link {
	if amnezia.Looks(uri) {
		if config, err := amnezia.Parse(uri); err == nil {
			return config
		}
		return nil
	}
	if proxy.Looks(uri) {
		if parsed, err := proxy.Parse(uri); err == nil {
			return parsed
		}
		return nil
	}
	if parsed := vless.Parse(uri); parsed != nil {
		return parsed
	}
	return nil // не parsed: nil внутри интерфейса уже не nil
}
