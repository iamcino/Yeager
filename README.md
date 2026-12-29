<div align="center">

<img src="assets/icons/yeager.png" width="88" alt="Yeager">

# Yeager

**A smoother, more open Internet on Windows 11, in one switch.**<br>
Encrypted DNS, ad blocking, a connection engine and TCP tuning in one small app. Not a VPN: your traffic goes straight to the site, from your own IP.

**English** · [Tiếng Việt](README.vi.md)

[![GitHub release](https://img.shields.io/github/v/release/iamcino/Yeager?label=GitHub&logo=github&color=0a7aff)](https://github.com/iamcino/Yeager/releases)
[![GitLab release](https://img.shields.io/gitlab/v/release/cino-group/yeager?label=GitLab&logo=gitlab&color=fc6d26)](https://gitlab.com/cino-group/yeager/-/releases)
![Platform](https://img.shields.io/badge/platform-Windows%2011%20x64-0a7aff)
[![License: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-lightgrey)](LICENSE)

### [⬇ Download for Windows 11](https://github.com/iamcino/Yeager/releases/latest/download/yeager-setup.exe)

[Download from GitLab](https://gitlab.com/cino-group/yeager/-/releases/permalink/latest/downloads/Yeager-Setup.exe) · [What's new](CHANGELOG.md) · [Guide](docs/guide.md) · [Report a bug](https://github.com/iamcino/Yeager/issues)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/home-dark-en.png">
  <img src="assets/screenshots/home-light-en.png" width="760" alt="Yeager's home page: a small town behind a huge wall. The road runs from this PC past DNS, ad blocking and TCP, and the wing carries the connection over the wall to the web page">
</picture>

</div>

---

## Start in a minute

1. **Install.** Run the installer and accept the administrator prompt.
2. **Press Turn on** on Home, or click the wing.
3. **Browse as usual.** Yeager stays in the notification area when you close its window.

If Windows shows "Windows protected your PC", see [why, and how to check your download](docs/troubleshooting.md#windows-or-antivirus-warnings).

Prefer not to install? The `portable-x64.zip` on the [release page](https://github.com/iamcino/Yeager/releases/latest) runs from any folder.

## What it does

- **Opens sites that stall.** The engine helps HTTPS connections that your network keeps cutting, for every site or only the ones you pick.
- **Keeps name lookups private.** Encrypted DNS with Cloudflare, Google, AdGuard, Quad9, Control D, OpenDNS or your own server. It never falls back to plain DNS.
- **Blocks ads and trackers** in every app, with HaGeZi's lists matched on your PC.
- **Tunes TCP.** Measures your line and picks the Windows algorithm that fits it.
- **Puts everything back.** TCP and DNS return to how they were when you quit. If Yeager ever crashes, your DNS keeps working.
- **Stays small.** One native program, no runtime, no account, no telemetry.

<table>
<tr>
<td><picture><source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/dns-dark-en.png"><img src="assets/screenshots/dns-light-en.png" alt="DNS page with the encryption switches and the list of servers"></picture></td>
<td><picture><source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/adblock-dark-en.png"><img src="assets/screenshots/adblock-light-en.png" alt="Ad blocking page with the blocking levels"></picture></td>
</tr>
<tr>
<td><picture><source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/engine-dark-en.png"><img src="assets/screenshots/engine-light-en.png" alt="Engine page with the scope and the four modes"></picture></td>
<td><picture><source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/tcp-dark-en.png"><img src="assets/screenshots/tcp-light-en.png" alt="TCP page with the algorithms and the diagnosis"></picture></td>
</tr>
</table>

Prefer it plain? **Classic** has no scenery: one switch, four services, one accent color. Pick it under Settings > Appearance.

<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/classic-dark-en.png"><img src="assets/screenshots/classic-light-en.png" width="760" alt="Yeager in the Classic look: the state, the switch and seven days on the left, the services on the right"></picture></p>

The pictures are drawn from the app's own interface, with sample data.

## Requirements

- Windows 11 x64, or Windows Server 2022. Windows 10 is not supported: it lacks the encrypted DNS functions Yeager uses.
- Administrator rights, to change DNS and TCP settings and load the network driver.

## Questions

**Is it a VPN? Does it hide my IP address?** No. You connect to sites directly, from your own address.

**Will it slow down games?** The engine only looks at the packets that open a connection. Compatibility mode lets games and remote-control apps straight through.

**What does it send?** Nothing about you. [Privacy](PRIVACY.md) lists every connection Yeager makes.

**Something broke. How do I undo it?** Quit Yeager from its menu in the notification area: DNS and TCP go back to how they were. More in [Troubleshooting](docs/troubleshooting.md).

## Documentation

| You want to | Read |
|---|---|
| Know what each page and switch does | [Guide](docs/guide.md) |
| Fix a problem, or remove Yeager | [Troubleshooting](docs/troubleshooting.md) |
| Check a download or report a vulnerability | [Security](SECURITY.md) |
| Know how it works inside | [Design](docs/DESIGN.md) |
| Build it or make a release | [Build and release](docs/BUILD.md) |
| Report a bug or send a change | [Contributing](CONTRIBUTING.md) |

## License

Copyright (C) 2026 Cino and the Yeager contributors. The source is public under [PolyForm Noncommercial 1.0.0](LICENSE): free for noncommercial use, commercial use needs separate permission. Parts by others, such as WinDivert, Slint and the Inter font, keep their own licenses, listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

Yeager comes without warranty, and using it in line with local law and your provider's terms is up to you. It is not affiliated with Microsoft, Cloudflare, Google, WinDivert, Slint or *Attack on Titan*. See the [disclaimer](DISCLAIMER.md).

<p align="center">
  <a href="https://slint.dev"><img alt="Made with Slint" src="assets/icons/made-with-slint.png" height="48"></a>
</p>
