# Devour

Devour is a cross-platform VPN client for Windows, Linux, macOS, Android and
iOS, built from one C++20 / Qt 6 tree. It is provider-neutral: no server, key or
operator is built in. A user connects with an access key, an imported profile,
or a server they run themselves.

## Protocols

| Family | Windows | Linux | macOS / iOS | Android |
|---|---|---|---|---|
| WireGuard | WireGuardNT + WFP | kernel WireGuard + netlink | Go packet extension | `libdevour-wg-go.so` |
| AmneziaWG | pinned tunnel DLL | pinned `amneziawg-go` | Go packet extension | `libdevour-awg-go.so` |
| Xray / Reality | pinned Xray + Wintun | pinned Xray | sing-box packet extension | `libdevour-sing-box.so` |
| Hysteria2 | pinned Hysteria2 + Wintun | pinned Hysteria2 | sing-box packet extension | `libdevour-sing-box.so` |
| OpenVPN | pinned OpenVPN 2 | pinned OpenVPN 2 | OpenVPN3 packet extension | `libdevour-openvpn3.so` |

Device routing rules (Xray-compatible `geosite` / `geoip` matchers), split
tunneling by site and by application, a local traffic journal, and a
self-hosted server installer are part of the client.

The desktop client supports [GitHub mods, including an optional MCP server](docs/MODS.md).
See the [roadmap](docs/ROADMAP.md) for priorities and outstanding platform and
provider checks.

## Layout

| Path | Contents |
|---|---|
| `src/` | Core: protocol models, profile trust, connection orchestration, agent wire format |
| `app/`, `qml/` | Shared application layer and the Qt Quick UI (desktop and Android) |
| `agent/`, `runtime/` | Privileged agent and client daemon (Windows service, Linux system bus) |
| `android/`, `mobile/` | Android service and the mobile packet engines |
| `apple/` | macOS / iOS packet tunnel extension and engines |
| `linux/`, `packaging/` | Linux system integration, Windows installer, packaging |
| `transport/`, `third_party/` | Vendored and patched engines (Xray, Hysteria2, sing-box, WireGuard, AmneziaWG) |
| `contracts/` | Wire contracts and JSON schemas |
| `cli/`, `tui/` | Headless and terminal clients |
| `tests/` | Unit, QML and packaging tests |

## Building

CMake presets cover every platform; see `CMakePresets.json`.

```text
cmake --preset desktop-windows-release
cmake --build --preset desktop-windows-release
ctest --preset desktop-windows-release
```

Linux: `desktop-linux-x64-release`, macOS: `desktop-macos-arm64-release`,
Android: `android-arm64-release`, iOS: `ios-arm64-release`.
Qt 6.11 is used on every platform; dependencies are pinned through vcpkg.

## License

GPL-3.0-or-later. See `LICENSE` and `NOTICE` for third-party components.
