# Guide

**English** · [Tiếng Việt](guide.vi.md)

What each page of Yeager does. For problems, see [Troubleshooting](troubleshooting.md).

## Home

**Turn on** (or a click on the wing) turns on encrypted DNS and the engine. Pressing it again stops the engine only: encrypted DNS, ad blocking and TCP tuning each have their own switch and stay as you set them. Quitting Yeager puts Windows' DNS and TCP settings back.

- **Counters**: connections the engine steadied, resets from the network it stopped, and connections it let straight through.
- **The road**: the way your connections take, from this PC past DNS, ad blocking and TCP, over the wall to the web page. Each part shows how it is set. Click it to open its page beside the picture, and click another to go on there. The arrow or Esc goes back.
- **Web page: won't open?** Type a site and Yeager opens it as a browser would. It tells you where it stops (ad blocking, the DNS, the network or the site itself) and offers the fix as a button. If the connection is cut while the engine is on, Yeager tries the other modes and keeps the one that works, for that site only. Such sites are listed on the Engine page, where **Forget** undoes it. A site that only opens without the engine goes to **Skipped domains**. If the site offers HTTP/3, that is tried too: some networks block it, and now and then it is the only way through.

Closing the window keeps Yeager in the notification area. Its menu there turns Yeager on or off, pauses the engine and ad blocking for 5 minutes or 1 hour, and quits it.

## Engine

Some networks cut or stall HTTPS connections as they open. The engine sends the opening of a connection in a way that gets through, and drops resets that did not come from the real server. It needs encrypted DNS and turns it on.

| Setting | What it does |
|---|---|
| **Apply to: All** | Every web connection goes through the engine |
| **Apply to: Picked** | Only the domains you add, subdomains included |
| **Compatibility mode** | Games and remote-control apps go straight through, which avoids sign-in errors |
| **Skipped domains** | Domains the engine never touches |
| **Skipped apps** | Apps the engine never touches, by file name such as `discord.exe`. Encrypted DNS and ad blocking still apply |
| **Activity** | Today and the last 7 days: connections kept steady, resets blocked, connections passed straight through, ad queries blocked |

| Mode | When to use it |
|---|---|
| **Auto** | Start here. Suits most networks and works inside VPNs. Usually adds about 7 ms when a connection opens, nothing after that |
| **Fast** | Games, and WireGuard or NetBird tunnels |
| **Hardened** | Networks that keep cutting connections. Adds about 7 ms every time one opens |
| **Observe only** | Changes nothing and counts what the network does |

Your home network, other devices on it and DNS are never touched.

## TCP

How Windows sends data. This page works on its own, without the engine or DNS.

| Algorithm | Good for |
|---|---|
| **Auto** | Most people. CUBIC on a steady line, BBRv2 on loss or long routes. Measures again when you change networks |
| **BBRv2** | Lines that lose packets. Needs Windows 11 22H2 or later |
| **CUBIC** | Clean lines. Windows' default |
| **CTCP** | Long, fast routes |

- **Diagnose** uploads a test file with each algorithm, for about 40 seconds and up to 90 MB, then suggests the best one. Each algorithm shows the speed and delay it reached, until you change networks. It also grades how much your latency rises under load, from A to F.
- **Ping test** tells lag in your home from lag at your provider.
- **Low latency** lowers stutter in games and remote control. The network drops for a few seconds when you switch it.
- **Check TCP settings** finds Windows settings that "speed up your Internet" tools often break, and puts them back to the default. You can undo it.
- **Restore Windows defaults** undoes everything on this page.

## DNS

Encrypts the lookups that turn a name such as `example.com` into an address, so your network can't read or change them.

**DNS server.** Auto uses whichever of Cloudflare and Google answers faster.

| Server | Filters |
|---|---|
| Cloudflare, Google, Control D, OpenDNS | Nothing |
| AdGuard | Ads and trackers |
| Quad9 | Harmful sites |
| Your own server | Up to you. Paste the DoH address of NextDNS, a Control D profile or your own server; Yeager tests it before using it |

- **DNS cache** answers repeated lookups at once and switches server when one fails. Ad blocking and Split DNS need it.
- **Prefer IPv4** helps when your provider's IPv6 routes abroad are slow.
- **Nearest CDN server** tells Google, and only Google, the first three parts of your IPv4 address, so sites load from a server near you. Off by default.
- **Check** shows which server and protocol are in use.

**Split DNS** sends the names of your home network, NetBird and Tailscale to their own DNS, so they never reach a public server. When Tailscale or NetBird has a DNS server set for everything, those networks still answer their own names while websites use Yeager's DNS.

## Ad blocking

Blocks ads, trackers and harmful sites when an app looks up their name, so it works in every app. It needs encrypted DNS and the DNS cache.

- **Level**: Pro suits most people. Higher levels block more and break more sites. The *mini* lists are shorter and use less memory.
- **Block harmful sites** adds a list of phishing, malware and cryptojacking domains.
- **Recently blocked** shows the last names it stopped, each with an **Unblock** button. The list stays in memory and is gone when Yeager closes.
- **Unblocked domains** are never blocked. If a site breaks, add its domain here.

A browser with its own "secure DNS" turned on goes around Yeager. Turn that off in the browser.

## Settings

- **Connect on launch** turns Yeager on when it opens. **Start with Windows** opens it in the notification area when you sign in, and needs the installed version.
- **Updates**: Yeager looks for a new version at start and every 6 hours, on GitHub and GitLab. A new one shows in the corner of the main window. Yeager installs it only when you press **Update**, after checking the download against the release's checksums and Yeager's signature.
- **Settings backup** saves every choice and domain list to one file, which you can import on another PC.

## Appearance

Under **Settings > Appearance**. The window is made of one of five materials, and answers your touch the way that material would:

| Material | When you touch it |
|---|---|
| **Porcelain** | Hard, stops dead, a ripple of cobalt runs under the glaze |
| **Glass** | A drop of glass follows the pointer and bends what is under it; the desktop shows through, blurred |
| **Paper** | Folds and opens again |
| **Ink** | The stroke appears slowly, a drop spreads in the sheet |
| **Cinder** | Coal warms where the pointer rests and cools by itself. It burns in one of five colors |

**Classic** is the plain look beside them: no material and no scenery, the state and the switch on the left, the services on the right, and one accent color that you choose. When a new version is out, a button on every page installs it. Classic stays through the seasons.

From 1 December to 6 January **Christmas**, in wool, is the default, and from two weeks before the lunar new year to a week after it **Tết**, in lacquer. The Tết of 2027 came early, with version 1.12.0, and stays until 13 February. You can pick another at any time. After the season the window goes back to the material you chose, or to Porcelain.

Yeager's icon in the tray, on the taskbar, on the desktop and in the Start menu follows the look. Light or dark and language can each stay on **Auto** and follow Windows. **Compact density** fits more on screen. When Windows has animations off, high contrast on or transparency off, Yeager does the same.
