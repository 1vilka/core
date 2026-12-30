// Package amnezia разбирает подключения AmneziaWG: файл .conf и ключ vpn:// из приложения Amnezia. Обычный WireGuard — то же
// самое, только без маскировки.
package amnezia

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type Config struct {
	Name       string
	Host       string
	Port       int
	PrivateKey string // ключи в hex: так их ждёт движок
	PublicKey  string
	SharedKey  string
	Addresses  []netip.Addr
	DNS        []netip.Addr
	MTU        int
	KeepAlive  int
	Mask       map[string]string // параметры маскировки: jc, jmin, … i5; пусто — обычный WireGuard
}

const (
	section    = "[interface]"
	defaultMTU = 1376 // как в приложении Amnezia: с маскировкой пакеты длиннее, чем у WireGuard
)

var maskNames = []string{"Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4", "I5"}

// Looks — похоже ли это на подключение Amnezia, пусть и испорченное.
func Looks(text string) bool {
	return IsKey(text) || strings.Contains(strings.ToLower(text), section)
}

// Parse разбирает и файл, и ключ. Текст ошибки можно показать человеку.
func Parse(text string) (*Config, error) {
	if IsKey(text) {
		return parseKey(text)
	}
	return parseFile(text)
}

func parseFile(text string) (*Config, error) {
	c := &Config{MTU: defaultMTU, Mask: map[string]string{}}
	damaged := func(name string) error {
		return fmt.Errorf("Конфигурация Amnezia повреждена: проверьте строку %s", name)
	}
	part, peers := "", 0
	for _, line := range strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if comment, ok := strings.CutPrefix(line, "#"); ok {
			if part == "" && c.Name == "" { // название пишем сюда сами, см. String
				c.Name = strings.TrimSpace(comment)
			}
			continue
		}
		if strings.HasPrefix(line, "[") {
			if part = strings.ToLower(line); part == "[peer]" {
				peers++
			}
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, damaged(line)
		}
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		// Знак # в I1–I5 — часть значения, в остальных строках это комментарий
		key := strings.ToLower(name)
		if len(key) != 2 || key[0] != 'i' {
			value, _, _ = strings.Cut(value, "#")
			value = strings.TrimSpace(value)
		}
		if value == "" {
			continue
		}
		var err error
		switch part + key {
		case "[interface]privatekey":
			c.PrivateKey, err = keyHex(value)
		case "[interface]address":
			c.Addresses, err = addresses(value)
		case "[interface]dns":
			c.DNS, _ = addresses(value) // кроме адресов здесь бывают домены поиска, они не нужны
		case "[interface]mtu":
			c.MTU, err = number(value, 576, 1500)
		case "[peer]publickey":
			c.PublicKey, err = keyHex(value)
		case "[peer]presharedkey":
			c.SharedKey, err = keyHex(value)
		case "[peer]persistentkeepalive":
			if value != "off" {
				c.KeepAlive, err = number(value, 0, 65535)
			}
		case "[peer]endpoint":
			host, port, e := net.SplitHostPort(value)
			if e != nil || host == "" || strings.ContainsAny(host, " \t") {
				return nil, damaged(name)
			}
			c.Host = host
			c.Port, err = number(port, 1, 65535)
		default:
			if i := slices.IndexFunc(maskNames, func(x string) bool { return strings.EqualFold(x, name) }); i >= 0 && part == section {
				if value != "0" || key[0] == 'h' { // ноль — «не нужно», а движок его не принимает
					c.Mask[key] = value
				}
				if !maskValue(key, value) {
					return nil, damaged(name)
				}
			}
			// AllowedIPs, ListenPort, Table и команды PostUp не нужны: что идёт через сервер, решает сама программа
		}
		if err != nil {
			return nil, damaged(name)
		}
	}
	if peers > 1 {
		return nil, errors.New("В конфигурации несколько серверов [Peer], а нужен один")
	}
	for name, missing := range map[string]bool{"PrivateKey": c.PrivateKey == "", "Address": len(c.Addresses) == 0,
		"PublicKey": c.PublicKey == "", "Endpoint": c.Host == ""} {
		if missing {
			return nil, fmt.Errorf("Конфигурация Amnezia скопирована не целиком: нет строки %s", name)
		}
	}
	if c.Mask["jc"] == "" {
		delete(c.Mask, "jmin")
		delete(c.Mask, "jmax")
	}
	if low, high := c.Mask["jmin"], c.Mask["jmax"]; c.Mask["jc"] != "" {
		a, _ := strconv.Atoi(low)
		b, _ := strconv.Atoi(high)
		if a > b {
			return nil, damaged("Jmax")
		}
	}
	return c, nil
}

var (
	header  = regexp.MustCompile(`^\d{1,10}(-\d{1,10})?$`)
	packets = regexp.MustCompile(`^(\s*<[^<>]+>)+\s*$`)
)

// maskValue отсекает то, что испортило бы настройки движка; остальное проверит он сам.
func maskValue(key, value string) bool {
	switch key[0] {
	case 'h':
		return header.MatchString(value)
	case 'i':
		return packets.MatchString(value)
	}
	_, err := number(value, 0, 1500)
	return err == nil
}

func number(text string, low, high int) (int, error) {
	value, err := strconv.Atoi(text)
	if err == nil && (value < low || value > high) {
		err = strconv.ErrRange
	}
	return value, err
}

func keyHex(text string) (string, error) {
	data, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(data) != 32 {
		return "", errors.New("не ключ")
	}
	return hex.EncodeToString(data), nil
}

func addresses(text string) (found []netip.Addr, err error) {
	for _, part := range strings.Split(text, ",") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		address, e := netip.ParseAddr(part)
		if prefix, e2 := netip.ParsePrefix(part); e2 == nil {
			address, e = prefix.Addr(), nil
		}
		if e != nil {
			err = e
			continue
		}
		found = append(found, address)
	}
	return found, err
}

// Plain — обычный WireGuard, без маскировки.
func (c *Config) Plain() bool { return len(c.Mask) == 0 }

func (c *Config) Title() string   { return c.Name }
func (c *Config) Address() string { return c.Host }

// Identity — всё, кроме названия.
func (c *Config) Identity() string {
	same := *c
	same.Name = ""
	return same.String()
}

// String — тот же файл .conf, но только с тем, что нужно. В таком виде подключение и хранится.
func (c *Config) String() string {
	var b strings.Builder
	line := func(name, value string) {
		if value != "" {
			fmt.Fprintf(&b, "%s = %s\n", name, value)
		}
	}
	if c.Name != "" {
		fmt.Fprintf(&b, "# %s\n", strings.Join(strings.Fields(c.Name), " "))
	}
	b.WriteString("[Interface]\n")
	line("PrivateKey", keyText(c.PrivateKey))
	line("Address", join(c.Addresses))
	line("DNS", join(c.DNS))
	line("MTU", strconv.Itoa(c.MTU))
	for _, name := range maskNames {
		line(name, c.Mask[strings.ToLower(name)])
	}
	b.WriteString("[Peer]\n")
	line("PublicKey", keyText(c.PublicKey))
	line("PresharedKey", keyText(c.SharedKey))
	line("Endpoint", net.JoinHostPort(c.Host, strconv.Itoa(c.Port)))
	if c.KeepAlive > 0 {
		line("PersistentKeepalive", strconv.Itoa(c.KeepAlive))
	}
	return b.String()
}

func keyText(key string) string {
	data, _ := hex.DecodeString(key)
	return base64.StdEncoding.EncodeToString(data)
}

func join(list []netip.Addr) string {
	var parts []string
	for _, address := range list {
		parts = append(parts, address.String())
	}
	return strings.Join(parts, ", ")
}

// Device — настройки для движка. endpoint — уже найденный адрес сервера.
func (c *Config) Device(endpoint netip.AddrPort) string {
	var b strings.Builder
	b.WriteString("private_key=" + c.PrivateKey + "\n")
	for _, name := range maskNames {
		if value := c.Mask[strings.ToLower(name)]; value != "" {
			b.WriteString(strings.ToLower(name) + "=" + value + "\n")
		}
	}
	b.WriteString("public_key=" + c.PublicKey + "\n")
	if c.SharedKey != "" {
		b.WriteString("preshared_key=" + c.SharedKey + "\n")
	}
	b.WriteString("endpoint=" + endpoint.String() + "\n")
	fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", c.KeepAlive)
	b.WriteString("allowed_ip=0.0.0.0/0\nallowed_ip=::/0\n")
	return b.String()
}

// Padding — сколько лишних байт в каждом пакете с данными.
func (c *Config) Padding() int {
	size, _ := strconv.Atoi(c.Mask["s4"])
	return size
}
