# Design

**English** · [Tiếng Việt](DESIGN.vi.md)

How Yeager is put together and the rules its code follows. For using the app,
see the [Guide](guide.md); for building it, [Build and release](BUILD.md).

> Written for version 1.13.0 · Windows 11 x64 · Rust, Slint and WinDivert

## 1. Principles

Yeager is a local network helper, **not** a VPN, proxy or anonymiser.

1. **Transparent.** Browsers and apps need no proxy settings and no extra
   certificate. Traffic goes directly to its destination from the user's own
   IP address and stays end-to-end encrypted.
2. **Precise.** Act only where it helps (one port, an optional domain list);
   everything else runs at native speed.
3. **Reversible.** Every system change is saved first and put back on disable,
   on exit, and on the next launch after a crash.
4. **Light.** One native binary in the system tray, low idle memory, short CPU
   bursts only while connections are being set up.
5. **Security-software friendly.** Windows APIs instead of hidden PowerShell or
   raw registry writes; no fake packets or unusual TCP flags.

## 2. Architecture

A Cargo workspace whose crates are named after *Attack on Titan* characters:

```
yeager/
├── crates/
│   ├── app/                 Yeager: Slint UI, tray, orchestration (yeager.exe)
│   ├── levi/                Levi:   connection engine library + levi.exe CLI
│   ├── erwin/               Erwin:  TCP tuning, site check, config, startup task
│   ├── hange/               Hange:  DNS over HTTPS resolver, Windows DNS setup, blocklists
│   ├── common/              shared types, config model, errors, process helpers
│   ├── shots/               draws the README pictures from the app's own UI
│   └── icu-segmenter-data/  line-breaking tables without the word lists (see Size)
├── assets/                  driver files, icons, screenshots
├── tools/                   release, signing, CI guards
└── docs/
```

### Data flow

```
 Browser / apps
       │
       ▼
 Windows TCP/IP stack ──── Erwin: congestion control (BBRv2 / CUBIC / CTCP)
       │
       ├── DNS (port 53) ──► Hange stub 127.0.0.1:53 ──► DoH over HTTP/3 (→ HTTP/2) ──► provider
       │
       └── HTTPS (443) ────► Levi: All / Domain list ──► Internet
```

### Feature dependencies

- The engine requires encrypted DNS: enabling the engine enables DoH first;
  disabling DoH stops the engine.
- DoH and TCP tuning each run on their own.

## 3. Modules

### app — Yeager

- Slint pages: Home, Engine, TCP, DNS, Ad blocking, Settings and Appearance,
  plus the domain editors, the site check and the license page. Every text has
  a Vietnamese and an English version.
- **Cino-UI** draws the window frame (minimize, maximize, close, Snap Layouts),
  the controls and the materials. `cino_ui::bootstrap!` loads and saves the
  Appearance choices in `%APPDATA%\Yeager\appearance.ini` and follows
  Windows' light or dark mode, language, transparency, contrast and text size when
  Windows announces a change. Rust only reacts outside the window:
  `backdrop-changed` sets the DWM backdrop and `min-size-changed` the native
  minimum size.
- **Text size.** Fixed row heights add `Theme.line-grow`, and the
  smallest window width grows with the text.
- **Look** (`look.rs`, `ui/surfaces.slint`, `ui/home.slint`): porcelain, glass,
  paper, ink and cinder from Cino-UI, whose controls they also shape, wool in the Christmas season and lacquer at Tết, each the default while it lasts. `Config`
  keeps the choice. The wing (`tools/wing.py`) and the town on Home
  (`tools/route_map.py`) are made anew in each material (`tools/crafts.py`), light and dark; the tray
  and taskbar icons are scaled from the same wing. The exe holds one icon
  per material: its own is that of the release, and `shortcuts.rs` points the
  desktop, Start menu and taskbar shortcuts at the one in use.
- **Classic** (`ui/classic.slint`, `ui/classic-parts.slint`): the look without a
  material, `look::CLASSIC` in `Config` and `Theme.classic` in the kit. It has its
  own first page (`ClassicState`, `ClassicServices`); the other pages are the same,
  and their main choices (`ui/signs.slint`) turn into rows or a slider.
- **Layout**: the window is the road a connection takes (`RouteMap`), and every
  object on it is the way into its settings. The map slides so that the open
  object stands beside the one sheet with its page. `road.rs` draws the SVGs
  once per material and scale, because Slint would redraw them on every frame.
  It also tells which object is drawn under the pointer, so an object answers all
  over its own shape. A new object needs its place in `PLACES`.
- **Choices** (`ui/signs.slint`): each page has its own way to choose, and the
  object in the town follows: the DNS server in use is a board of the signpost
  (`tools/boards.py`), blocking levels are bars in the gate, TCP algorithms are
  lanes, engine modes are flights over the wall. What is rarely used is folded.
- **Title row**: Windows drags the window by all of it, so Back sits below it.
- **Tray** (`tray-icon` and `muda`): closing the window hides it there, *Quit*
  exits. *Pause* stops the engine and ad blocking for 5 minutes or 1 hour.
- **Site check**: asks the blocklist, then `erwin::site` opens the site once
  over TCP and TLS. `site_check.rs` turns the outcome into one sentence and at
  most one button.
- **Settings backup**: one JSON file with the config, the appearance and the
  domain lists. Importing restarts Yeager.
- Long work runs on background threads and reports back to the UI thread.
- On exit: stop the engine, restore TCP, take the DNS settings back.
- The engine is reached only through `crates/app/src/engine.rs`.
- Carries a `requireAdministrator` manifest and the icon via `embed-resource`.

### levi — connection engine

- Native Rust library linked into `yeager.exe`, plus a standalone `levi.exe`
  command-line build.
- Embeds the signed WinDivert 2.2 driver and unpacks it on start; no separate
  install. The files in `%TEMP%\Yeager_bin` are checked byte-for-byte against
  the embedded copies and kept open read-only while the engine runs, so they
  cannot be swapped; a mismatch is replaced, and a fresh `Yeager_bin-*` folder
  is used if the old one cannot be trusted.
- Supports 4 Transport Profiles (`ResilienceProfile`):
  - `Auto` (default, used by `start`): ClientHellos with the padding extension
    get the `Fast` split, the rest get the `Hardened` split. Browsers with
    post-quantum key shares no longer pad, so they get `Hardened`.
  - `Fast`: 3-way In-Order Multi-Split (0ms added delay, optimal for gaming & WireGuard VPN tunnels).
  - `Hardened`: Stream Anti-Tampering Multi-Split (Disorder + Calibrated Jitter 3.3ms..3.5ms).
  - `Observe`: passive; counts handshakes, drops no reset and sends every
    packet unchanged.
- `set_site_profiles` gives single sites a profile of their own, over the
  engine's and over Compatibility Mode; `Observe` there means straight through.
- Levi only changes where TCP segments begin and end. It never rewrites the
  ClientHello bytes, because the server hashes them into the handshake
  transcript. Crafted segments carry at most 1200 bytes of payload.
- Scope: `All` (every outgoing TCP 443 connection) or `HostList` (listed
  domains and their subdomains only).
- Non-blocking: bounded pool of 4 to 6 worker threads communicating via `sync_channel(256)`,
  completely eliminating Windows thread allocation churn.
- Outbound, the kernel filter only passes packets that start a TLS
  ClientHello (`tcp.Payload[0] == 0x16`, `[5] == 0x01`), so ordinary HTTPS data,
  ACKs and keepalives never reach user space. It also passes packets that end
  the way a browser's ClientHello ends (an empty GREASE extension or a TLS 1.3
  PSK binder), because a post-quantum ClientHello spans two packets. If the
  first has no site name, Levi holds it for at most 5 ms (`hold.rs`), joins the
  two and splits them as one; if nothing follows, it goes out unchanged. Inline paths do not allocate;
  only a job for the worker pool copies its packet.
- Anti-tampering: Inbound Middlebox RST Silencer drops spoofed reset packets
  on port 443 before they reach application sockets. Only resets on a
  connection whose ClientHello Levi split in the last 3.5 s are considered,
  and a reset whose TTL / Hop Limit matches the server's SYN-ACK (within 2) is
  let through, since it comes from the server itself.
- Local traffic is never touched: private and local destinations (RFC 1918,
  100.64.0.0/10 shared address space, loopback, link-local, ULA) and IPv6
  destinations on the same /64 as the source pass straight through.
- Real-time telemetry: exposes atomic counters (`STATS_HANDSHAKES`,
  `STATS_STABILIZED`, `STATS_DROPPED_RSTS`, `STATS_ABNORMAL_RSTS` (dropped
  before the server had answered; the one the app shows),
  `STATS_SERVER_RSTS_PASSED`, `STATS_JOINED_HELLOS`,
  `STATS_MULTI_SEGMENT_HELLOS`, `STATS_SNI_BEYOND_FIRST_SEGMENT`,
  `STATS_QUEUE_FULL`, `STATS_SEND_ERRORS`, `STATS_FAULTS`) for UI and telemetry dashboards.
- Encrypted DNS resolvers (DoH) and a built-in list of sensitive services
  always pass through untouched; Levi also ignores packets it has itself sent
  (`!impostor`). Captured packets are reinjected exactly as received.
- `start(&Config)`, `start_with_profile(&Config, ResilienceProfile)`, `stop()`,
  `is_running()` and `last_error()`. `stop()` first stops new capture, reinjects
  every queued packet and lets the workers finish, then closes the handle. If
  the capture thread ever crashes, Levi stops capturing and passes all traffic
  through (fail open); `last_error()` says why.
- Maintained by the project owner.

### erwin — TCP tuning and configuration

- Sets the Windows congestion provider for the `internet` TCP template via
  `netsh int tcp set supplemental`, plus the pacing profile.
- **Auto:** pings 1.1.1.1 and 8.8.8.8; a clean, stable link gets CUBIC, loss,
  jitter or a long path gets BBRv2.
- **Auto** needs two or more lost echoes before it counts loss, ignores a
  target that blocks ICMP and takes jitter from the steadiest target.
- **Diagnose:** timed uploads (`POST /__up`) to `speed.cloudflare.com` with
  each candidate, two rounds with the second reversed, comparing throughput
  and latency under load, then suggests the best (a congestion controller only
  paces what this PC sends). It grades the latency rise under load A to F
  (bufferbloat) and can be cancelled; the app cancels it on exit.
- **Latency check:** pings the router of the adapter on the Internet route
  (`GetBestInterface`), 1.1.1.1 and 8.8.8.8, and Cloudflare over IPv6 when
  there is an IPv6 route; finds the path MTU with don't-fragment pings.
- **TCP health** (`health.rs`): reads receive window auto-tuning, RSS and the
  initial RTO from `netsh`, fixes them to Windows' defaults after saving
  `tcp-health-backup.json`, and can put that copy back. These are not undone
  on exit or uninstall, since they are Windows' own defaults.
- Apply, restore and reset carry a generation number, so quick toggles end in
  the state asked for last. `netsh`, `powercfg` and `schtasks` run from
  System32 by full path.
- Backs up the original provider and pacing to `tcp-backup.json` before the
  first change; `restore()` puts them back; *Restore Windows defaults* restores
  the backup or, without one, CUBIC with pacing off.
- Owns the persisted `Config` (`%LOCALAPPDATA%\Yeager\config.json`, written
  atomically) and the elevated logon scheduled task used for launch at login,
  which is only created for an exe in Program Files.

### hange — encrypted DNS

- Local stub on `127.0.0.1:53` and `[::1]:53` (UDP and TCP) with a TTL-aware
  LRU cache of 4096 entries. Positive answers are kept at least 60 s (TTL 0
  is never cached). Resolvers are dialled by IP, so there is no plaintext
  bootstrap.
- Keep-warm: while queries came in the last 15 min, a connection idle for
  40 s gets one small query (checked every 45 s), so the next lookup does not
  pay for a new TLS/QUIC handshake. Nothing is sent while the PC is idle.
- A new upstream connection is raced over every resolver address and both
  DNS over HTTP/3 and HTTP/2 at once (3 s to connect, 1.5 s per query). The
  first answer is returned and, of the routes that answer within another
  second, the quickest is kept. HTTP/3 is left out of races for 2 min after
  none of its routes answered, doubling up to 30 min; the route in use is
  raced again every 10 min in the background.
- A connection that has been quiet for 10 s may have died with the PC asleep:
  if it does not answer within 0.3 s, new ones are raced beside it. When
  Windows reports another network, every connection is dropped, and what was
  learned about HTTP/3, the backup and the faster provider with it.
- Started without a network, DNS is set up all the same, and each adapter is
  pointed at the stub as it comes online.
- Expired answers are served (TTL 30 s) when the upstream fails or takes over
  0.4 s, up to a day past their TTL, and refreshed in the background
  (RFC 8767).
- Providers: Cloudflare, Google, AdGuard, Quad9, Control D, OpenDNS, and the
  user's own server by its DoH address. The app sends that one a test query
  before it is saved.
- TLS is rustls with aws-lc-rs. Connections offer post-quantum key exchange
  (X25519MLKEM768) first.
- Upstreams sit in a pool: the chosen provider and a backup (Cloudflare falls
  back to Google, every other provider to Cloudflare) that answers after the
  chosen one has failed for 10 s; the chosen one is retried every 30 s. In
  Auto mode the pool holds Cloudflare and Google; the first time both answer
  a timed probe it takes the faster, and after that moves to the other one
  when it measures over 20% (and at least 5 ms) faster twice in a row, checked
  every 30 min. Providers that filter are never picked automatically.
- Split DNS sends LAN and mesh (NetBird, Tailscale) names to their own
  resolvers. Those answers are cached for 5 s to 60 s, and a failure is
  answered NXDOMAIN with a 5 s SOA, never SERVFAIL, so Windows does not ask
  the next resolver (the public DoH server) for a private name.
- EDNS Client Subnet is off by default and, when on, only sent to Google as
  your IPv4 address cut to /24, looked up once per network.
- Optional ad and tracker blocking with a HaGeZi list (off by default, Pro
  when turned on): lists are downloaded over HTTPS, checked every 24 h with
  ETag and Last-Modified, and kept in `%LOCALAPPDATA%\Yeager\blocklists`. A
  blocked name gets `0.0.0.0` or `::`. Each list loads on its own, so a broken
  file never turns off the other list; it is named in the status and
  downloaded again at once.
- The app shows each provider's route and latency: the one in use from its
  live queries, the others from one small query per address and transport
  while the DNS page is open (every 2 min at most).
- Each online adapter lists the stub first and then the provider's resolvers,
  with Windows' own DoH required (no UDP fallback), so a stopped stub degrades
  to Windows DoH, never plaintext. If port 53 is taken or *DNS cache* is off, only Windows DoH is used. In Auto mode Windows lists
  Cloudflare behind the stub.
- Windows 11 asks an adapter's DoH servers before its other ones, whatever
  their order, so the list alone would leave the stub unused. A rule for every
  name in the Name Resolution Policy Table names the stub alone. Its key is
  volatile (gone after a restart or a power cut), and a second, windowless
  Yeager process waits for the first to end and removes the rule, even after a
  crash. When NetBird or Tailscale has a rule for every name, Yeager adds one
  per top-level domain instead: their own names keep going to them, the web
  goes to the stub. The rule is left out while another kind of VPN has DNS
  servers of its own or another program or policy has a rule for every name;
  the Ad blocking page then says so.
- Adapter DNS is set through the IP Helper API (`GetAdaptersAddresses`,
  `SetInterfaceDnsSettings` with per-server DoH properties).
- Uses the Windows certificate store, so antivirus TLS scanning keeps working.
- Before the first change, each adapter's own DNS servers and DoH settings
  are saved to `dns-backup.json`; if they cannot be read or the file cannot
  be written, that adapter is left alone. Disabling writes them back exactly
  (an adapter with no record goes back to DHCP); leftovers from a crash are
  cleaned on the next launch. An internal test suite checks the result from
  outside the app.

### common

`Config`, `Scope`, `Congestion`, `DohProvider`, the shared `Error` type and the
process helpers that run system tools without a console window.

## 4. Size

One file to download and run, so every megabyte counts.

- The release profile optimises for size, links with full LTO in one codegen
  unit and strips symbols.
- Slint breaks lines with ICU4X, whose word lists for Chinese, Japanese, Thai,
  Lao, Khmer and Burmese take 3 MB. The interface is Vietnamese and English, so
  `[patch.crates-io]` swaps in `crates/icu-segmenter-data`, the same tables
  without those lists. `tools/trim_icu_data.py` builds that copy, and CI fails
  if the full crate comes back.
- No packer such as UPX: antivirus programs distrust packed files.
- Yeager keeps unwinding on panic, although aborting would be smaller. The
  engine relies on it to let traffic through if its capture thread fails.

## 5. Rules to keep

- The WinDivert `.sys` driver is signed by its authors; keep the official
  binaries in `assets/engine/`.
- The README and the release page must show the "Made with Slint" badge (see
  [THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md)).
- No real IP address in a published picture. `crates/shots` uses sample data
  from the documentation ranges.
