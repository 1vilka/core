package amnezia

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

const (
	keyScheme  = "vpn://"
	keyMaxSize = 4 << 20 // больше настоящий ключ не бывает, а архив-бомба бывает
)

func IsKey(text string) bool {
	text = strings.TrimSpace(text)
	return len(text) >= len(keyScheme) && strings.EqualFold(text[:len(keyScheme)], keyScheme)
}

type protocol struct {
	LastConfig string `json:"last_config"` // JSON внутри строки
}

type container struct {
	Name      string    `json:"container"`
	AWG       *protocol `json:"awg"`
	WireGuard *protocol `json:"wireguard"`
}

// parseKey: внутри vpn:// лежит JSON со всеми протоколами сервера, обычно сжатый. Берём только AmneziaWG или WireGuard:
// в ключе с полным доступом бывает и пароль от сервера, хранить его незачем.
func parseKey(text string) (*Config, error) {
	damaged := errors.New("Ключ Amnezia повреждён или скопирован не целиком")
	encoded := strings.TrimRight(strings.TrimSpace(text)[len(keyScheme):], "=/")
	encoded = strings.NewReplacer("+", "-", "/", "_").Replace(strings.Join(strings.Fields(encoded), ""))
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, damaged
	}
	if len(data) > 4 && data[0] != '{' { // сжато Qt: четыре байта длины, дальше zlib
		reader, err := zlib.NewReader(bytes.NewReader(data[4:]))
		if err != nil {
			return nil, damaged
		}
		if data, err = io.ReadAll(io.LimitReader(reader, keyMaxSize)); err != nil {
			return nil, damaged
		}
	}
	var key struct {
		Containers  []container     `json:"containers"`
		Default     string          `json:"defaultContainer"`
		Description string          `json:"description"`
		DNS1        string          `json:"dns1"`
		DNS2        string          `json:"dns2"`
		APIConfig   json.RawMessage `json:"api_config"`
		APIKey      string          `json:"api_key"`
	}
	if json.Unmarshal(data, &key) != nil {
		return nil, damaged
	}
	var chosen *protocol
	for _, x := range key.Containers {
		found := x.AWG
		if found == nil {
			found = x.WireGuard
		}
		if found != nil && found.LastConfig != "" && (chosen == nil || x.Name == key.Default) {
			chosen = found
		}
	}
	if chosen == nil {
		switch {
		case key.APIConfig != nil || key.APIKey != "":
			return nil, errors.New("Это ключ подписки Amnezia, он работает только в их приложении. Скачайте в нём файл для AmneziaWG и добавьте его сюда")
		case len(key.Containers) == 0:
			return nil, damaged
		}
		return nil, errors.New("В этом ключе нет подключения AmneziaWG. В приложении Amnezia откройте «Поделиться», выберите протокол AmneziaWG и скопируйте ключ оттуда")
	}
	var last struct {
		Config string `json:"config"`
	}
	if json.Unmarshal([]byte(chosen.LastConfig), &last) != nil || last.Config == "" {
		return nil, damaged
	}
	config, err := parseFile(strings.NewReplacer("$PRIMARY_DNS", key.DNS1, "$SECONDARY_DNS", key.DNS2).Replace(last.Config))
	if err != nil {
		return nil, err
	}
	config.Name = strings.TrimSpace(key.Description)
	return config, nil
}
