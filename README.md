# Razvilka Core

**Русский** | [English](README.en.md)

Ядро VPN-клиента Razvilka, общее для Windows, Linux, macOS и Android. Внутри — [Xray-core](https://github.com/XTLS/Xray-core)
движок [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go), TUIC и AnyTLS из [sing-quic](https://github.com/SagerNet/sing-quic) и [sing-anytls](https://github.com/anytls/sing-anytls).

- **Подключения:** VLESS (raw, ws, xhttp, grpc, httpupgrade; без шифрования, TLS, Reality), VMess, Trojan, Shadowsocks (и 2022),
  Hysteria2 (маскировка salamander, смена портов), TUIC v5, AnyTLS, AmneziaWG до версии 2.0 и WireGuard. Принимает ссылки, ключи `vpn://` из приложения Amnezia и файлы `.conf`.
- **Разный трафик через разные серверы:** сайт, программа, остальной TCP и остальной UDP могут идти каждый через свой сервер.
- **Смена на ходу:** сервер и правила меняются без остановки туннеля, поэтому трафик не утекает.
- **Запасной путь:** сервер из правила можно временно заменить основным, не трогая сами правила.
- Блокировка рекламы со счётчиком, раздача через прокси в домашнюю сеть, замер серверов настоящим запросом, расход по серверам.

## Что где

| Пакет | Что делает |
|---|---|
| `core` | запуск ядра, правила, смена сервера, счётчики |
| `link`, `vless`, `proxy`, `amnezia` | разбор подключений |
| `mobile` | прослойка для Android, из неё `gomobile` делает `core.aar` |
| `tools/geo` | вырезает из списков Xray только нужные |
| `tools/android` | собирает `core.aar` и списки в `dist/` |

## Сборка

```bash
go test ./...
go run ./tools/android              # нужны JDK, Android SDK и NDK: ANDROID_HOME, ANDROID_NDK_HOME, JAVA_HOME
go run ./tools/android -abi arm64   # быстрее, только для одного процессора
```

В программе на Go:

```go
engine, err := core.Start(core.Options{Tun: true, UDP: "home"})
engine.Use(link.Parse("vless://…"))            // основной сервер
engine.Route("home", link.Parse(amneziaConf))  // остальной UDP — через него
```

Маршруты и DNS в Linux и macOS, права и защиту от утечек обеспечивает сама программа: ядро только поднимает туннель.
iOS пока не проверялась.

## Лицензия

[GPL-3.0](LICENSE). Xray-core распространяется по MPL-2.0, amneziawg-go — по MIT, sing-quic и sing-anytls — по GPL-3.0.
