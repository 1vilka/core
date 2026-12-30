# Razvilka Core

[Русский](README.md) | **English**

The core of the Razvilka VPN client, shared by Windows, Linux, macOS and Android. Built on [Xray-core](https://github.com/XTLS/Xray-core),
the [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go) engine, and TUIC and AnyTLS from [sing-quic](https://github.com/SagerNet/sing-quic) and [sing-anytls](https://github.com/anytls/sing-anytls).

- **Connections:** VLESS (raw, ws, xhttp, grpc, httpupgrade; no encryption, TLS, Reality), VMess, Trojan, Shadowsocks (including 2022),
  Hysteria2 (salamander obfuscation, port hopping), TUIC v5, AnyTLS, AmneziaWG up to 2.0, and WireGuard. Accepts links, `vpn://` keys from the Amnezia app and `.conf` files.
- **Different traffic through different servers:** a site, an app, the remaining TCP and the remaining UDP can each use their own server.
- **Changes on the fly:** the server and the rules change without stopping the tunnel, so no traffic leaks.
- **Fallback:** a server used in a rule can be temporarily replaced by the main one without touching the rules.
- Ad blocking with a counter, sharing the VPN on a home network through a proxy, measuring servers with a real request, per-server traffic usage.

## Layout

| Package | What it does |
|---|---|
| `core` | starting the core, rules, switching servers, counters |
| `link`, `vless`, `proxy`, `amnezia` | parsing connections |
| `mobile` | the Android layer that `gomobile` turns into `core.aar` |
| `tools/geo` | extracts only the needed parts of the Xray lists |
| `tools/android` | builds `core.aar` and the lists into `dist/` |

## Building

```bash
go test ./...
go run ./tools/android              # needs the JDK, Android SDK and NDK: ANDROID_HOME, ANDROID_NDK_HOME, JAVA_HOME
go run ./tools/android -abi arm64   # faster, for a single architecture
```

In a Go program:

```go
engine, err := core.Start(core.Options{Tun: true, UDP: "home"})
engine.Use(link.Parse("vless://…"))            // main server
engine.Route("home", link.Parse(amneziaConf))  // the remaining UDP goes through this one
```

Routes and DNS on Linux and macOS, privileges and leak protection are up to the program itself: the core only brings up the tunnel.
iOS has not been tested yet.

## License

[GPL-3.0](LICENSE). Xray-core is distributed under MPL-2.0, amneziawg-go under MIT, sing-quic and sing-anytls under GPL-3.0.
