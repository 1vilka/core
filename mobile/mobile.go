// Package mobile — ядро для телефонов: gomobile делает из него библиотеку. Типы здесь только те, которые он умеет, поэтому
// списки передаются в JSON, а серверы — ссылками.
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/1vilka/core/core"
	"github.com/1vilka/core/link"
)

// Init — папка, где лежат ru-site.dat и ru-ip.dat. Вызывать до NewCore.
func Init(folder string) { os.Setenv("xray.location.asset", folder) }

// ParseOwn разбирает свои подключения: JSON-список с id, name, details и uri. Текст ошибки можно показать человеку.
func ParseOwn(text string) (string, error) {
	found, err := link.ParseOwn(text)
	if err != nil {
		return "", err
	}
	checker, err := NewCore("{}", -1)
	if err != nil {
		return "", err
	}
	defer checker.Close()
	for _, own := range found { // ключи и остальные настройки проверяет ядро
		if _, err := checker.engine.Dialer(own.Link); err != nil {
			return "", errors.New("Ссылка повреждена или скопирована не целиком")
		}
	}
	return encode(found), nil
}

type Core struct {
	engine *core.Engine

	mu    sync.Mutex
	names map[string]string // Identity → id сервера
}

const tunFd = "xray.tun.fd"

var starting sync.Mutex // дескриптор туннеля Xray берёт из общей на весь процесс переменной

// NewCore запускает ядро. options — поля core.Options в JSON; fd — туннель от системы, -1 — ядро только для замеров.
func NewCore(options string, fd int) (*Core, error) {
	o, err := parse(options)
	if err != nil {
		return nil, err
	}
	o.Tun = fd >= 0
	starting.Lock()
	defer starting.Unlock()
	if o.Tun {
		os.Setenv(tunFd, strconv.Itoa(fd))
		defer os.Unsetenv(tunFd)
	}
	engine, err := core.Start(o)
	if err != nil {
		return nil, err
	}
	return &Core{engine: engine, names: map[string]string{}}, nil
}

func parse(options string) (o core.Options, err error) {
	err = json.Unmarshal([]byte(options), &o)
	return o, err
}

func (c *Core) Close() error { return c.engine.Close() }

func (c *Core) server(id, uri string) (link.Link, error) {
	server := link.Parse(uri)
	if server == nil {
		return nil, errors.New("ссылка не разобралась")
	}
	if id != "" {
		c.mu.Lock()
		c.names[server.Identity()] = id
		c.mu.Unlock()
	}
	return server, nil
}

// Use делает сервер основным.
func (c *Core) Use(id, uri string) error {
	server, err := c.server(id, uri)
	if err != nil {
		return err
	}
	return c.engine.Use(server)
}

// Route задаёт сервер для правил, которые ссылаются на id. С пустым uri они работают через основной.
func (c *Core) Route(id, uri string) error {
	if uri == "" {
		return c.engine.Route(id, nil)
	}
	server, err := c.server(id, uri)
	if err != nil {
		return err
	}
	return c.engine.Route(id, server)
}

// SetRules меняет правила на ходу.
func (c *Core) SetRules(options string) error {
	o, err := parse(options)
	if err != nil {
		return err
	}
	return c.engine.SetRules(o)
}

// Rebind — сеть телефона сменилась.
func (c *Core) Rebind() { c.engine.Rebind() }

// Received и RouteReceived — сколько байт пришло через основной сервер и по правилам для id.
func (c *Core) Received() int64               { return c.engine.Received() }
func (c *Core) RouteReceived(id string) int64 { return c.engine.RouteReceived(id) }

type traffic struct {
	Servers map[string]int64 `json:"servers"`
	Direct  int64            `json:"direct"`
	Ads     int64            `json:"ads"`
	Down    int64            `json:"down"`
	Up      int64            `json:"up"`
}

// Traffic — счётчики с запуска в JSON: байты по id серверов, напрямую, сколько раз заблокирована реклама и сколько
// всего скачано и отправлено.
func (c *Core) Traffic() string {
	byIdentity, direct := c.engine.Traffic()
	down, up := c.engine.Flow()
	t := traffic{map[string]int64{}, direct, c.engine.Blocked(), down, up}
	c.mu.Lock()
	defer c.mu.Unlock()
	for identity, bytes := range byIdentity {
		if id := c.names[identity]; id != "" {
			t.Servers[id] += bytes
		}
	}
	return encode(t)
}

// Measure — сколько миллисекунд занял настоящий запрос через сервер.
func (c *Core) Measure(id, uri, url string, timeout int) (int64, error) {
	server, err := c.server(id, uri)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Millisecond)
	defer cancel()
	took, err := c.engine.Measure(ctx, server, url)
	return max(took.Milliseconds(), 1), err
}

func encode(value any) string {
	data, err := json.Marshal(value)
	if err != nil {
		panic(err) // только строки и числа
	}
	return string(data)
}
