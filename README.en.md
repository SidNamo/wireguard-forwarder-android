# WireGuard Forwarder for Android

[한국어](README.md) | [English](README.en.md)

A TCP port forwarder that reaches services behind a WireGuard server without using Android's VPN slot.

## Purpose

Android allows only one active VPN app at a time. This app runs WireGuard in user space inside the app and exposes it through local ports or a proxy, so internal services stay reachable while another VPN is on.

## Features

- Profiles from `.conf` files, QR codes or manual entry
- Several WireGuard profiles connected at once, with a profile chosen per rule
- TCP forwarding, HTTP to HTTPS conversion, and domain restrictions based on SNI and Host
- SOCKS5 and HTTP proxies that route by destination address
- Encrypted backup and restore, connection after boot, and reconnection after network changes

## Architecture

```text
Apps / browser ─▶ 127.0.0.1 port or proxy ─▶ Go engine (user-space WireGuard) ─▶ Remote service
                      Java app (UI, profiles, foreground service)
```

## Technical challenges

- **Connecting Go and Android:** The network engine is written in Go and embedded in the Java app with gomobile.
- **Protecting settings:** Profiles containing private keys are stored with AES-256-GCM backed by Android Keystore.
- **Certificate validation:** HTTPS conversion still checks the domain and the certificate authorities trusted by Android.

## Tech stack

Java, Android SDK, Go, gomobile, WireGuard, Wireproxy, Docker, GitHub Actions

## Build

```bash
docker compose run --rm --build apk
```

See the [user guide](docs/USER_GUIDE.md) (Korean) for setup and usage. All example addresses are fictional.

## Status

- [x] Profiles, forwarding, proxies and backup
- [x] Docker and GitHub Actions build setup

## TODO

- [ ] Measure long-running background stability on different devices
- [ ] Document compatibility with other VPNs
- [ ] Add more unit tests for the Go engine
- [ ] Evaluate UDP forwarding

AI coding tools were used during development.
