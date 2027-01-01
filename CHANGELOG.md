# Changelog

**English** · [Tiếng Việt](CHANGELOG.vi.md)

All notable changes to Yeager are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed
- Classic has a sixth accent color, **Aqua**, and starts with it. A green, orange, pink or violet you picked stays; if you had blue, pick it once more under Settings > Appearance.

## [1.13.0] - 2026-12-29

### Added
- A new look, **Classic**: plain sheets, one accent color of your choice, light and dark. The state and the switch stay on the left, the services on the right. Pick it under Settings > Appearance. It has its own icon, and it stays through the seasons.
- In Classic a new version shows as a button on every page. One press downloads and installs it.

### Changed
- On PCs with an older Intel graphics driver the processor draws the window, because such a driver could squeeze the picture to one side.
- The first page after the PC wakes up or joins another Wi-Fi opens sooner: Yeager no longer waits for a DNS connection that is already dead.
- If the engine stops on an error, it starts itself again.
- An ad block list that could not be downloaded without a network is tried again as soon as there is one, not an hour later.

### Fixed
- Started before the PC had a network, as when Windows starts faster than the Wi-Fi, Yeager stayed off. It now starts by itself once there is one.
- The Client Subnet option only worked after you had opened Settings, and stopped when DNS was switched.
- The engine could show as on after another program had closed its driver.
- Quickly turning encrypted DNS off and on could leave it the wrong way round.
- Your own DNS server is found again after it moves to another address, also while the window is closed.

## [1.12.0] - 2026-12-27

### Added
- Tết is here early: Yeager wears polished lacquer from this version until 13 February 2027, in place of Christmas, and its icon is in lacquer too. You can pick another material under Settings > Appearance.
- A new version shows in the corner of the main window, and one press on **Update** installs it.
- TCP > Diagnose shows how far it is, and what speed and delay each algorithm reached on your network.
- Engine > **Skipped apps**: connections of the apps you list go straight through. Encrypted DNS and ad blocking still apply to them.
- Engine > Activity shows the last 7 days, and today's numbers stay when Yeager restarts. They are kept on your PC only.
- **Site won't open?** also tries HTTP/3, and tells you when your network blocks it or when only HTTP/3 gets through.

### Changed
- Updated Cino UI to 0.20.4. The TCP, Engine, Ad blocking, DNS and Settings pages are tidier.

### Fixed
- TCP: a suggestion goes away once you apply it, or when you change networks. It used to stay.
- The names in the town are no longer cut off by an open page.
- An update that comes from GitLab downloads about 10 MB, not 27 MB.

## [1.11.1] - 2026-12-26

### Changed
- An update is also checked for Yeager's own signature before it is installed.
- Yeager keeps a small log of its updates on your PC, `%LOCALAPPDATA%\Yeager\update.log`. It is never sent.

### Fixed
- Updates no longer stop because a file of the last update is still in use.
- If the new version does not start, Yeager goes back to the old one and says why. It used to stay closed.
- A download that breaks off or arrives damaged is tried again, from GitHub and GitLab in turn.
- With no network yet when Yeager starts, it looks for updates again after 1, 5 and 30 minutes, not after 6 hours.
- When an update fails, the message names the real reason: no network, a full disk, a file in use, or an antivirus.

## [1.11.0] - 2026-12-26

### Changed
- Installing, updating and removing Yeager have a window of their own, in Vietnamese and English, with the town in the material you like. The installer is now Yeager itself, so the first download is about 27 MB; updates are about 10 MB.
- Removing Yeager keeps your settings unless you tick the box to delete them.

### Fixed
- Yeager's window no longer stays empty on some PCs, such as those with a Ryzen 7 7840HS. It is drawn with Direct3D 12 now, or by the CPU where that does not start.
- Start with Windows: Yeager waits in the tray after sign-in, as the setting says. It used to open its window.
- A section that unfolds at the foot of a page scrolls into view.

## [1.10.0] - 2026-12-26

### Added
- Tết, in polished lacquer, is the default from two weeks before the first day of the lunar new year until a week after it. The town gets an apricot tree, lanterns, a New Year's pole, rice cakes, a kumquat and a drum, and petals fall for a few seconds when you open Yeager or turn it on. If you chose another material at Christmas, Tết still comes.
- A fifth material, Cinder: coal on ash that warms where the pointer rests. It burns in orange, red, green, blue or violet.
- Wi-Fi that needs a sign-in (hotels, cafes, airports): Yeager notices, opens the sign-in page if you agree, and turns encrypted DNS back on once you are online.
- Glass: a drop of glass follows the pointer and bends the picture under it, and you choose how clear the window is.

### Changed
- The town is built anew in each material: painted porcelain, clear glass, folded paper, brush strokes, knitting, polished lacquer. Buttons, switches and lists are made of it too.
- Each page has its own way to choose: DNS servers stand in a list with their speed and the one in use is a signpost board, blocking levels are bars in a gate, TCP runs in lanes, engine modes fly over the wall. The object in the town follows your choice. What you rarely need is folded away.
- Home: the connections kept steady and the resets blocked stand beside the web page and the wall.
- The Christmas wing wears a Santa hat.
- Updates download about 7 MB instead of 19 MB.
- In the tray, Yeager waits for Windows to call it instead of waking more than 30 times a second.

### Fixed
- Home: every object answers when you point at it, all over its shape and in every material. It used to work only some of the time.
- Home: the names of the objects can be read under a Windows contrast theme.

## [1.9.1] - 2026-12-24

### Added
- Christmas comes to the town: a tree, lights on the wall, snow on the roofs, presents, a snowman, and Santa's sleigh. Snow falls for a few seconds when you open Yeager or turn it on.

### Fixed
- Home: the houses stand in front of the wall instead of being cut off by it, and the wall's left end has its full thickness.
- Home: the round ground lies centred under the wall.
- Home: TCP is easy to click, also on its line. The area of ad blocking used to reach into it.
- Home: the DNS line shows who answers and how fast ("Google · 48 ms") and no longer runs over the edge of the town.
- Home: the edge of the round ground is one smooth band, without a corner in the middle.

## [1.9.0] - 2026-12-24

### Added
- "Site won't open?" now tries the other modes by itself when a connection is cut, and keeps the one that works for that site only. Those sites are listed on the Engine page, where you can forget them.
- A new look for the whole app. The window is a small town behind a huge wall, and shows the road your connections take: from this PC, past DNS, ad blocking and TCP, over the wall to the web page. Click any part of it to open its settings, or the wing to turn Yeager on or off.
- Four materials to choose from: Porcelain, Glass, Paper and Ink. Each answers your touch in its own way, and has its own wing in the window, the tray, the taskbar and the shortcuts.
- Christmas, in wool, is the default until 6 January. After that you get the material you chose, or Porcelain.

### Changed
- The materials replace the Cinder and Liquid Glass themes and the accent color. If you used Liquid Glass, Glass is chosen for you.
- The text of Auto and Hardened mode now states the delay they really add when a connection opens.

### Fixed
- The first site opened after Yeager started could wait 3 to 12 seconds for its DNS answer.
- The engine missed up to about half of the connections of new Chrome and Edge versions, because their opening no longer fits in one packet. It now handles them.
- "Abnormal resets blocked" no longer counts ordinary closing connections.

## [1.8.0] - 2026-12-23

### Added
- Appearance > Auto for light or dark mode, language and accent color: they follow Windows. A new install starts on Auto; your current choices are kept.
- Appearance > Compact density: buttons, rows and the sidebar get 4px shorter, so more fits on screen. Off by default.
- "Site won't open?" on Home: type a site and Yeager tries to open it, says where it stops (ad blocking, the DNS, the network, the site itself) and offers the fix as one button.
- Ad blocking: "Recently blocked" lists the last names it stopped, each with an Unblock button. The list lives in memory only and is never written to disk.
- Tray menu > Pause: turns the engine and ad blocking off for 5 minutes or 1 hour, then back on by itself.
- DNS > Your own server: use NextDNS, a Control D profile or any other DoH server by its address. Yeager tests it before using it.
- General > Settings backup: export every choice and domain list to one file, and import it on another PC.

### Changed
- The installer and the portable zip are about 1 MB smaller than in 1.7.1.
- Encrypted DNS connections now also resist future quantum computers when the DNS server supports it.
- Yeager wakes less often in the tray: it follows Windows' colors and language when Windows announces a change instead of checking every few seconds.
- Updated Cino-UI to 0.15.4: pages and dialogs fade and rise in smoothly (Windows' reduce-motion setting turns this off), and secondary buttons have a visible edge.
- TCP algorithm: picking one switches at once, with no separate Apply button.
- DNS page: the DNS server comes right after encryption, the Split DNS options are greyed out while Split DNS is off, and "Nearest CDN server" says it only works with Google DNS.
- Ad blocking: unblocked domains are edited inside Yeager instead of Notepad. `allow.txt` and its comments are kept.
- Ad blocking: the three "mini" lists are folded under "Lighter lists".
- TCP algorithm on Auto: Yeager measures again after you change networks (Wi-Fi to cable, another Wi-Fi, a VPN), and switches if another algorithm fits better.
- Ad blocking also catches ad hosts hidden behind a name of the site itself (CNAME). Unblocking the site unblocks them too.
- On a slow or shaky connection, sites you have visited open sooner: a recent DNS answer is used after 0.4 seconds instead of 1.5.
- Large counts have thousands separators, and each setting has one name on every page.

### Fixed
- Split DNS asks NetBird itself for names in your NetBird network, not the public DNS servers set for it.
- The "Import suggestions" label in the target domain list is no longer cut off: it now sits above its buttons.
- Ad blocking, the DNS cache and Split DNS now work for every app. Windows 11 was skipping Yeager's local DNS and asking the encrypted DNS server directly, so ads got through.
- Ad blocking also works next to Tailscale and NetBird when they handle all DNS. Names inside those networks still go to them; websites go to Yeager's DNS instead of the DNS server set in Tailscale or NetBird.
- If another VPN brings its own DNS, the Ad blocking page says that some ads may get through.
- Ad blocking no longer says it is on while the local DNS is not running (DNS cache off, or port 53 taken by another program). The page says why and links to the DNS page.
- In Observe only mode, Home no longer claims to be stabilising connections.
- The "Picked domains" choice is no longer cut off in Vietnamese.
- Prefer IPv4 no longer breaks sites that only have IPv6.
- Labels in the Home card keep a visible edge in light Liquid Glass.

## [1.7.1] - 2026-12-20

### Added
- Every release now also publishes the signed installer under the stable name `yeager-setup.exe`, so the newest installer always sits at `https://github.com/iamcino/Yeager/releases/latest/download/yeager-setup.exe`. The release workflow checks the published asset list and fails if that file is missing or is not the same bytes as `Yeager-Setup-<version>.exe`.

### Changed
- When an update is out, the tray icon shows the Windows 11 update dot: a blue dot with a white up arrow at the top right, set off from the icon by a thin gap so it stands out on light and dark taskbars. It replaces the small green arrow.
- Updated Cino-UI to 0.11.2: Liquid Glass rims on cards, dialogs, buttons and switches no longer look jagged at the corners at 125-200% display scale.
- Screen readers name the LAN DNS server field.

### Fixed
- On a light taskbar the tray icon no longer shows faint horizontal lines across its tile.
- The "Light" label of the theme switch is no longer cut off at 225% text size, and Liquid Glass icons keep their outline in a contrast theme.

## [1.7.0] - 2026-12-20

### Added
- Yeager follows Windows contrast themes (Settings > Accessibility > Contrast themes): every page then uses only the colours of your chosen theme.
- Yeager follows Windows text size (Settings > Accessibility > Text size), up to 225%: rows, the sidebar and the buttons grow with the text instead of cutting it off, and the Home overview cards stack in one column when two no longer fit.
- Screen readers name the power button, the Split DNS switches and the ad blocking switch.
- The Yeager and ad blocking logos follow the theme: a light tile in light mode, the glass tile in Liquid Glass, and the system colours in a contrast theme.
- The tray icon follows the taskbar colour: on a light taskbar it gets a light tile and a dark wing tip, and it switches within a couple of seconds when you change Windows mode.

### Changed
- Updated Cino-UI to 0.11.0: smoother curved edges, accent colours and status text that are easier to read in both light and dark mode, full keyboard use of dialogs, and the Windows 11 type sizes (page titles a little smaller, group titles a little larger).
- Closing the update dialog or a domain list puts the keyboard focus back on the button that opened it.
- Appearance choices are now saved the same way as in the other apps built on Cino-UI, in `%APPDATA%\Yeager\appearance.ini`. After updating, Yeager opens with the default look and language, so pick your theme, colours and language again on the Appearance page once.

## [1.6.1] - 2026-12-19

### Changed
- Updated Cino-UI to 0.10.0: smoother circles on colour swatches and radio buttons, crisper Liquid Glass icons and a polished sidebar.

### Fixed
- Fixed Gemini Desktop sign-in, signaling and push notifications being blocked: its Google domains now pass through like other AI services.

## [1.6.0] - 2026-12-18

### Added
- Yeager now remembers your Liquid Glass icon style when you reopen the app.

### Changed
- Updated Cino-UI to 0.9.1.

### Fixed
- Restoring a minimized or hidden window brings it back into view more reliably.
- Fixed transparency issues with the Mica and Liquid Glass backgrounds on Windows.

## [1.5.0] - 2026-12-17

### Added
- Two themes on the Appearance page: Cinder, the solid Windows 11 look Yeager has today, and Liquid Glass, with see-through glass over your desktop wallpaper. Liquid Glass has three glass styles (Regular, Clear, Crystal) and an opacity slider.
- A Frosted background switch: denser glass in Liquid Glass so text reads on any wallpaper, and the Mica wallpaper tint in Cinder on Windows 11 with smooth window corners.
- When Windows' Transparency effects are off or High Contrast is on, Liquid Glass uses solid, high-contrast surfaces instead of glass.

### Changed
- Cino-UI 0.7.2: Cinder stays the default and older settings open on it, cards have a lighter top edge like Windows 11 cards, and the thin dark line at the rounded window corners in dark mode is gone.
- Cino-UI 0.6.0: the dark theme now uses the Windows 11 charcoal greys instead of a cool near-black, and the light theme uses the Windows 11 base grey.
- The window can no longer be made narrower than the Home page needs, so the public IPv6 address on the Network card always stays on one line, even in its widest form. The Network column on Home is sized to fit it, and the minimum width is about 960 px.

### Fixed
- The tags under the Home status (provider, DNS, ad blocking) no longer spill out of their box when the name is long: they wrap to a new line and the box grows to fit.
- Split DNS labels now show proper Vietnamese accents.

## [1.4.0] - 2026-12-16

### Added
- An Ad blocking page with its own icon: pick a HaGeZi blocklist level, add malicious-site protection and see when the list was last updated. It works through encrypted DNS and stays off until you turn it on.
- The local DNS resolver answers blocked names on your computer from the HaGeZi lists, downloaded daily over HTTPS. A list that fails to download or load keeps the other one working and shows the error on the page.
- Three more encrypted DNS providers: Quad9, Control D and OpenDNS, for six in total.
- The TCP page grades bufferbloat A to F after a diagnosis, with a tip to turn on SQM or QoS on the router at C or worse, and a running diagnosis can be cancelled.
- A Windows TCP settings check on the TCP page finds settings that "speed up your Internet" tools often break (receive window auto-tuning, Receive-Side Scaling, initial RTO), sets them back to the Windows defaults and can undo that.
- The latency check on the TCP page also pings over IPv6 when your connection has an IPv6 route, finds the largest packet your connection carries (path MTU) and pings the router of the adapter you actually use for the Internet.
- Low latency mode now also tunes mobile broadband (WWAN) adapters.

### Changed
- A cleaner look built on Cino-UI's new tokens: the Inter typeface, a steady spacing grid, larger page titles and a unified title row with macOS-style spacing that keeps standard Windows caption buttons and Snap Layouts. The license note at the end of the License page now names Inter.
- A new app icon: a dark graphite squircle with a larger accent-to-cream wing. The sidebar shows a bigger mark and name, with the version at the foot of the sidebar.
- Home now opens with a status hero, three stat tiles and summary cards for Engine, DNS, TCP and the network.
- Shorter, plainer wording on every page in Vietnamese and English, with status badges in place of raw text.
- The window uses rounded corners drawn by Windows 11 on machines with a real graphics card, and keeps the classic shape elsewhere.
- The DNS page shows each provider with its own square icon beside its name, in one style: Cloudflare, Google Public DNS, AdGuard DNS, Quad9, Control D and OpenDNS. The Control D row now says it does no filtering, which is the plan Yeager uses.
- The TCP diagnosis now compares CUBIC, CTCP and BBRv2 by uploading (about 40 seconds, up to ~90 MB), since a congestion controller only paces what this PC sends. The CTCP row now says what it does: it ramps up fast on long, high-bandwidth links.
- The About section on the General page now opens with the app icon, name, version, a one-line description and the author, followed by links to GitHub, GitLab and the license. The license page title reads "General › License", like the Windows 11 Settings breadcrumb, and the text sits on a card.
- Sidebar and Home icons are now drawn as vectors, so their edges stay smooth at every display scale. Home gets a filled house in the same style as the other sidebar icons, the Network card a router icon and the License row a document with a ribbon.
- New installs now start with EDNS Client Subnet off. If you already use Yeager, your setting stays as it was; you can turn it off on the DNS page. When on, it is only sent to Google.
- The second DNS server Windows is given is now the chosen provider's encrypted DNS, so lookups no longer fall back to plain DNS.
- Dependencies refresh daily: a scheduled job moves every crate to its newest compatible release and the Rust pin to the newest stable, then opens one pull request for review. The build now uses Rust 1.100.1.
- The tray icon and its menu use the current tray-icon 0.28 and muda 0.22, and the Windows API bindings move to windows-sys 0.101.
- Cino-UI moves to the landed main 84f74b7, whose Windows API bindings use windows-sys 0.101.
- Start with Windows can only be turned on for a copy installed with the installer, in Program Files. The portable copy explains why, so no other program can borrow its administrator rights.
- Auto on the TCP page picks more carefully: a ping target that blocks ICMP is ignored, a single lost reply no longer counts as loss, and jitter comes from the steadiest target.

### Fixed
- With Split DNS on, lookups could leak to the router's plain DNS, and a local name that failed to resolve could be retried over the public encrypted DNS server.
- Each adapter's own DNS servers and encrypted DNS settings are now saved and written back exactly, including after a crash or when a new adapter appears. An adapter whose settings cannot be read or saved is left alone.
- Negative answers are cached for the time the server allows, replies no longer carry options the app did not ask for, and slow or mismatched answers from local resolvers are handled correctly.
- Provider comparison and failover are faster and more accurate, and network detection runs in parallel.
- When the engine stops itself after an internal error, its switch now turns off, in the window and the tray, and the log says what happened. Before, it kept showing as on while connections no longer went through it.
- The engine's Auto profile no longer breaks secure connections to sites whose TLS greeting carries padding. Levi now only changes where TCP segments are split, never the TLS records themselves.
- The engine stops cleanly: it sends on the packets it still holds before closing, and if part of it fails, traffic passes through unchanged instead of stalling.
- A reset sent by the real server is always let through, and addresses in 100.64.0.0/10, used by carrier-grade NAT and mesh VPNs such as NetBird or Tailscale, now count as local and go straight through.
- Turning TCP tuning on and off quickly now ends in the state you picked last.
- Restoring TCP and low latency settings is safer: Wi-Fi power saving goes back to the plan it came from, a setting of an unexpected type is left alone instead of deleted, and an adapter that needs a restart says so.
- A diagnosis run with TCP tuning off no longer leaves a backup file behind, and a damaged backup is replaced.

### Security
- Updated serde_json, url and pulldown-cmark past known advisories (RUSTSEC-2026-0649, -0650, -0659, -0592, -0433), replaced yanked serde releases, and CI now fails on any known RustSec vulnerability.
- The engine's network driver files are checked byte for byte against the copies built into Yeager before they load, and are held read-only while the engine runs.
- The Windows tools Yeager runs (netsh, powercfg, schtasks) are started from System32 by full path.
- The installer is now signed with the same certificate as yeager.exe and listed in SHA256SUMS.txt.

## [1.3.9] - 2026-12-15

### Changed
- The sidebar now floats as a rounded panel aligned with the first content card, with clear hover, pressed, focus and selected states on the Home entry.

## [1.3.8] - 2026-12-14

### Changed
- The About page now shows the license name taken from the package metadata with the full terms embedded, and the Home entry sits below the window caption.

## [1.3.7] - 2026-12-14
### Changed
- The license changes from MIT to PolyForm Noncommercial 1.0.0, applying from the next release. Noncommercial use stays free; commercial use requires separate permission.

### Fixed
- Sidebar navigation targets are larger and the sidebar now spans the full window height, so every section stays easy to reach.

## [1.3.6] - 2026-12-12
### Changed
- The window now uses the shared native frame, with a maximize button and Windows Snap support.
- The interface chrome now comes from the shared cino-ui kit, with no change to how it behaves.
- GitHub is now the primary release location, with GitLab kept as a mirror of the same files.

### Fixed
- The minimize and maximize caption buttons now respond reliably.

## [1.3.5] - 2026-12-10
### Added
- AI apps (including Windsurf for Devin) now keep working while Yeager is active - their sign-in and API domains always pass through Levi untouched.

### Changed
- Smaller download and install size: the app now uses the lightweight software renderer.
- Build, signing, release and repository-mirroring tools now run as Python scripts instead of PowerShell.

## [1.3.4] - 2026-12-09
### Changed
- Sidebar navigation icons now use the unified colored icon pack.

## [1.3.3] - 2026-12-08
### Changed
- Refreshed sidebar icons to the cino-ui kit glyphs (sliders, shield, bolt, globe, appearance) via the kit Icon component.

## [1.3.2] - 2026-12-08
### Fixed
- The native Windows title bar no longer reappears inside the frameless window after tray show, frame changes, or maximize/restore.
- Bitdefender updates now complete normally while Yeager is active - antivirus update traffic passes through Levi untouched.

## [1.3.1] - 2026-12-08
### Fixed
- **Window corners, rounded on every machine:** on some machines Windows does not round the frameless window itself, so the corners could still show square remnants or a pale crescent at the edges. Yeager now clips the window with a rounded region that tracks resizing and display scaling, keeping the corners clean in both dark and light themes on every machine.

## [1.3.0] - 2026-12-07
### Added
- **Split DNS:** names now route by domain, not by one public path. LAN names go to a local resolver you choose, NetBird and Tailscale names go to their own mesh resolvers, and everything else keeps the encrypted public path. NetBird and Tailscale are detected automatically when the feature turns on, and a mesh name that cannot be answered stays private - it never falls through to a public resolver.
- **Custom LAN DNS:** set your own resolver for local names, with a clear warning when the address you enter is a public one.
### Fixed
- **Window corners, truly rounded:** the frameless window no longer shows square corner remnants or a pale crescent at the edges; the rounding is clean in both dark and light themes.
- **DNS settings survive turning Split DNS off:** disabling the feature restores the exact adapter DNS settings from before it took over, instead of leaving a fallback resolver behind.
## [1.2.0] - 2026-12-01
### Added
- **Nearest CDN routing (ECS):** encrypted DNS can now send your /24 subnet to providers that support EDNS Client Subnet and prefers Google in Auto mode, so CDNs such as CloudFront, Akamai and BunnyCDN answer with the server nearest you. On by default; toggle it on the DNS page.
- **Prefer IPv4:** a new DNS toggle that returns empty IPv6 (AAAA) answers so apps stop stalling when your ISP's international IPv6 route is degraded. Off by default.
- **Faster DNS under load:** duplicate lookups for the same name are merged into one request, and popular names are refreshed in the background before their answers expire.
- Fresh installs now start with the DNS provider mode set to Auto.
- **Adobe Creative Cloud and Delta Force connections, fixed:** their licensing, sign-in and game endpoints now pass through untouched, ending the offline errors and connection failures the transport resilience could cause.

## [1.1.14] - 2026-12-01
### Fixed
- **Collapsed window on show, fixed:** a frameless window could shrink below its minimum size and stay collapsed when shown. The app now enforces a minimum inner size of 700x500 logical pixels, restores the window to 860x600 when it would otherwise open too small, and no longer remembers a minimized or undersized window size.

## [1.1.13] - 2026-11-29
### Fixed
- **Dota 2 and Marvel Rivals server connections, fixed:** Dota 2 relay connections and the Marvel Rivals sign-in and update services were not covered yet, so the games could fail to connect. Their relay, service, and anti-cheat addresses are covered now, and the publisher update and probe services pass through untouched.

## [1.1.12] - 2026-11-21
### Fixed
- **Riot Client sign-in in Vietnam, fixed:** a recent Riot Client update moved the Vietnam account check to a new VNGGames publishing service address that was not covered yet, and the connection handling could break that check. The new address is covered now, and the publisher sign-in and account services pass through untouched.

## [1.1.11] - 2026-11-20
### Fixed
- **Riot Client server connection, fixed:** in Vietnam the Riot Client signs in through the VNGGames/Garena publisher stack, and those sign-in and auth services were not covered yet, so the client kept failing with server connection errors. The publisher services are covered now, and the VNGGames patch downloads pass through untouched.

## [1.1.10] - 2026-11-19
### Fixed
- **Riot clients, back online:** the Riot client and League of Legends could show themselves offline on a healthy connection because part of the Riot service family was missing from Yeager's coverage. The family is covered in full now, and Riot's patch and asset downloads pass through untouched, like other game content delivery.

## [1.1.9] - 2026-11-19
### Fixed
- **Steam Cloud, kept whole:** cloud save buckets and the content CDN now pass through untouched, ending the resets that broke sync mid-flight - the Steam platform itself stays under Levi's guard.
- **A steadier first hello:** clients whose handshake carries no padding now take the out-of-order path with calibrated jitter, so their greeting survives the middleboxes.

## [1.1.8] - 2026-11-18
### Changed
- **Steam now travels under Levi's guard:** Compatibility Mode no longer waves the Steam ecosystem straight through - cloud saves, content and community connections are steadied by Levi like every other, ending the quiet failures that left cloud saves unsynced.
- **One Steam domain covers them all:** in Selected hosts scope, naming any single Steam domain now brings the whole ecosystem under protection - store, community, content and cloud storage alike.
- **A Steam shortcut:** the Selected hosts sheet gains a one-tap Steam import.

## [1.1.7] - 2026-11-17
### Changed
- **The Levi engine, refined:** Levi's connection craft has been polished to a finer sheen — every opening handshake now flows with a smoother, more graceful cadence, coaxing even the most stubborn of connections into a calm and steady rhythm.

## [1.1.6] - 2026-11-13

### Changed
- **GitHub mirrors GitLab:** GitLab is the main repository; GitHub carries the same commits and tags, and its releases carry the same signed files as GitLab's, copied and checked by `tools/release-github.py` instead of being built and signed again. `tools/sync-github.py` keeps the two in step.

## [1.1.5] - 2026-11-09

### Changed
- **Updates from GitHub or GitLab:** the update check asks both sites at once and takes the newest version either has, then downloads from that site, or from the other one if the download fails. Updates keep working when one site is unreachable.
- **About** shows links to the project on GitHub and GitLab, each with its logo.

## [1.1.4] - 2026-11-09

### Changed
- **New code signing certificate:** releases are now signed with a new Yeager certificate, thumbprint `9131F99C0B198E81FBA0F5818D0637B4A14D4CF1` (`docs/signing/Yeager-codesign.cer`). It replaces `0E9C6BBE35AC13E58F951C446F2B524FA7297DCA`, whose private key is no longer usable. Releases are also published on [GitLab](https://gitlab.com/cino-group/yeager/-/releases).
- **Enforce Windows 11 / Windows Server 2022+ minimum requirement:**
  - Yeager's DNS-over-HTTPS engine (Hange) and Levi connection engine inherently rely on Windows 11 native DoH APIs (`DNS_INTERFACE_SETTINGS3` / `SetInterfaceDnsSettings`).
  - Added strict pre-flight OS compatibility checks in both GUI (`yeager.exe`) and CLI (`levi.exe`) rejecting Windows builds older than 20348 (Windows 10).
  - Harmless CLI queries (`--help`, `--version`, `--license`) continue to operate freely regardless of OS version.
  - Runtime OS check automatically restores any lingering network, TCP, or DNS configurations to system defaults before exit.
  - Modernized installer packaging with strict `MinVersion=10.0.20348` preventing installation attempts on Windows 10.

## [1.1.3] - 2026-11-03

### Added
- **Authenticode Code Signing:** All distributed executables (`yeager.exe`, `levi.exe`, and `Yeager-Setup-1.1.3.exe`) are now digitally signed with Authenticode signatures pinned to thumbprint `0E9C6BBE35AC13E58F951C446F2B524FA7297DCA` and RFC 3161 timestamps via DigiCert.
- **Standalone Levi CLI Enhancements:** `levi.exe` now embeds complete Windows PE metadata: application version info (`VERSIONINFO`), official application icon, and `asInvoker` UAC manifest for seamless execution in standard and elevated consoles alike.
- **VirusTotal Reference Sidecar:** Automated decoupled post-release verification scanning with structured JSON reporting (`virustotal-v1.1.3.json`) detailing engine verdicts and transparent analysis stats.
- **POSIX LF Checksum Manifest:** Official release assets are strictly verifiable via standardized POSIX LF `SHA256SUMS.txt`.

### Changed
- Modernized installer packaging built with Inno Setup 7 and normalized numeric PE file versioning (`1.1.3.0`).

## [1.1.2] - 2026-11-01

### Fixed
- UltraViewer gets its ID right away again when it connects over port 443. Connections whose server name is not a full domain (a single word such as "ultraviewer", "localhost" or a bare IP address) are now always left untouched.
- The installer and release notes now state the real requirement, Windows 11 or Windows Server 2022 (x64). Earlier notes said Windows 10 1809, but Yeager's DNS over HTTPS relies on Windows features that only exist on Windows 11.

### Changed
- **New logo:** an ascending wing that fades from blue to white, on the app, the installer, the taskbar and the tray. In the sidebar it follows the accent color you pick on the Appearance page, and while Yeager is on the tray icon lights up in that color too.
- Turning Compatibility Mode on or off and editing the domain lists now take effect immediately without restarting the engine, so open connections (games, remote sessions, downloads) are not dropped.
- The "Games" and "Remote tools" import buttons use the engine's own lists, so new remote tools are never imported as games.

## [1.1.1] - 2026-11-01

### Added
- **Compatibility Mode** (replaces Game Shield, your setting carries over). Besides games and launchers, remote support tools such as UltraViewer, TeamViewer, AnyDesk, RustDesk, Parsec and Splashtop now pass through untouched, which fixes UltraViewer's "Cannot get ID".
- Connections that do not name a server (for example apps that connect straight to an IP address) are always left untouched.
- **Domain list sheets.** Custom exclusions and the target domain list now open in their own window from a Manage button: Enter adds, Delete removes the selected row, Esc closes. Duplicates are pointed out instead of added twice, and `*.example.com` is accepted as `example.com`.
- The target domain list can import suggested game and remote tool domains in one click.
- The home page shows whether Compatibility Mode is on and how many connections were left untouched.

### Changed
- The Engine page is shorter: domain lists no longer sit on the page, only their counts, and the target domain list only shows when the scope is "By domain".
- List edits are saved as you type and applied once when you close the window, instead of restarting the engine after every change.

## [1.1.0] - 2026-10-31

### Added
- **Game Shield.** Connections of games and launchers (Ubisoft Connect, Riot, Steam, Battle.net, EA, Epic, Xbox) now pass through the engine untouched, so logins and anti-cheat checks are not tripped by connection stabilisation. It is on by default and has a switch on the Engine page; the home page shows whether it is on.
- **Excluded domains:** a list on the Engine page for any other domain the engine should always leave alone (subdomains included).
- The Engine page counts the connections left untouched.

## [1.0.9] - 2026-10-31

### Added
- **One Yeager at a time.** Opening Yeager while it is already running, from the Start menu, the desktop shortcut or a second double-click, brings the running window to the front, even when it is hidden in the tray, instead of starting a second copy that would fight over the same TCP and DNS settings.

### Changed
- **Updates finish cleanly.** After an in-app update the new version waits for the old one to close and put the network settings back before it starts, so Yeager is always running again once the update is done.
- **Network card:** on networks that have an IPv6 address but no working IPv6 connection, Refresh shows the public IPv6 address as unavailable after about 3 seconds instead of up to 10. IPv4-only networks still finish at once.
- **Low latency:** a shorter description that says what the mode is for (games, remote desktop), that the network drops for a few seconds when it is switched, and that part of it only takes effect after a Windows restart.
- `yeager.exe` file properties now describe Yeager as a Windows network optimization and transport resilience app.

## [1.0.8] - 2026-10-30

### Changed
- Local DNS keeps its connection to the provider warm while you are using the PC, so the first lookup after a pause no longer waits for a new handshake. Nothing is sent while the PC is idle.
- Local DNS keeps answers for at least 60 seconds, so sites with very short TTLs are not looked up again and again.
- Engine: faster handling of new connections in the Auto and Fast profiles, and AdGuard DNS traffic is left untouched like the other encrypted DNS providers.
- Network card: IPv6 is no longer looked up on networks without IPv6, so Refresh finishes at once on IPv4-only connections.

### Fixed
- Sidebar icons are now drawn as vector shapes instead of recoloured images, so they no longer show up with pieces missing.

## [1.0.7] - 2026-10-30

### Added
- Engine: an **Observe** transport profile that changes no packets and only counts connections and injected resets, to check safely how the network behaves.
- Home page: a **Network** card with your local and public IPv4 and IPv6 addresses, and a Refresh button.
- The window can be resized by dragging its edges and corners, and opens at the size you left it.

### Changed
- Engine: injected resets are only dropped while a connection is being opened (about 3.5 s), so a real server closing an established connection is no longer held up.
- Engine: traffic to private and local addresses, and to IPv6 devices on the same /64 network as your PC (a NAS, a TV…), goes straight through at full LAN speed.
- The window opens larger (860 × 600).

### Fixed
- Long values on the home page, such as the encrypted DNS status, are cut with "…" instead of running past the card.
- Sidebar icons are drawn grey instead of black underneath their colour, to keep black dots from showing on them.

## [1.0.6] - 2026-10-30

### Added
- Engine: three transport profiles. **Auto** (default) picks **Fast**, which splits the start of each HTTPS connection into three in-order pieces and adds no latency, on direct lines and inside WireGuard / NetBird tunnels alike. **Hardened** sends the pieces out of order with a short calibrated pause (about 3.4 ms) for networks that tamper harder. Choose one on the Engine page; the home page shows the one in use.
- Engine page: live counters for connections stabilised and abnormal resets blocked; the sidebar status also shows how many resets were blocked.
- `levi.exe`: `--profile auto|fast|hardened`, and a summary of the counters when it stops.

### Changed
- Engine: injected connection resets are now dropped at the driver level, before they reach the app's sockets.
- Engine: per-connection work runs on a fixed pool of 4–6 worker threads instead of a new thread per connection, and stopping the engine takes well under a second.

## [1.0.5] - 2026-10-30

### Added
- DNS page: an **Automatic** provider that uses whichever of Cloudflare and Google answers faster. AdGuard stays a choice of its own, since it blocks ads.
- Each DNS provider shows the transport and latency it gets on your network (for example "HTTP/2 · 35 ms"); the home page shows the latency of the DNS in use.
- If the chosen DNS provider stays unreachable for 10 seconds, another one stands in until it is back, and the app says so (with AdGuard: ads are not blocked meanwhile).
- While a DNS server is unreachable, recently visited sites keep opening from the cache.

### Changed
- "Speed up with HTTP/3" is now **Local DNS**: it tries every server address over HTTP/3 and HTTP/2 at once and keeps the fastest route, instead of always preferring IPv4 and HTTP/3.
- The DNS latency on the home page is measured with real DNS queries instead of ping.

### Fixed
- AdGuard DNS no longer stalls for a few seconds after switching to it or about once a minute, and now uses its fastest route (often IPv6 over HTTP/2).

## [1.0.4] - 2026-10-29

### Added
- AdGuard DNS as a third DNS provider, for blocking ads and trackers. The DNS page now lists Cloudflare, Google and AdGuard with their logos.
- The tray icon shows a small green arrow when a new version is out.

### Changed
- New logo colors: white wing behind, blue wing in front.
- Engine: steadier connections and lower CPU use.
- The changelog is now split into English (`CHANGELOG.md`) and Vietnamese (`CHANGELOG.vi.md`).

### Fixed
- When Yeager starts with Windows, the tray icon now lights up as soon as the taskbar is ready, instead of only after turning Yeager off and on.

## [1.0.3] - 2026-10-29

### Changed
- Diagnose also measures CTCP, alongside CUBIC and BBRv2.
- "Restore Windows defaults" also turns low-latency mode off and puts those settings back.

### Fixed
- The ISP above the status pill now shows: the lookup falls back to the AS number Cloudflare sends, retries while the network comes up, and logs why when it fails.
- The logo's rim is even on all four sides.

## [1.0.2] - 2026-10-29

### Added
- In-app updates, as in EasyKey: Yeager checks GitHub for a new release at start and every few hours, shows **↑ Update to …** in the sidebar and tray, and on **Update** downloads the new `yeager.exe`, checks its SHA-256, replaces itself and restarts. Can be turned off under General → Updates.
- Releases also carry `yeager.exe` on its own, listed in `SHA256SUMS.txt`.
- Low-latency mode (TCP page): turns off delayed ACKs and Nagle on the adapters in use and adapter power saving; everything is put back when switched off.
- Ping check on the TCP page (router, 1.1.1.1, 8.8.8.8) tells whether lag comes from the home network or the ISP; the home page shows the ping to the DNS server in use.
- The tray icon's rim lights up in the accent color while Yeager is on; the tray menu shows the engine scope, TCP algorithm and DNS in use, and follows the app's theme and language.

- The sidebar shows your ISP, looked up from Cloudflare once at start and again by Diagnose.

### Changed
- New app icon from Cino's finished artwork, sharp at every size.
- The README version badge and download link follow the latest release.

### Fixed
- The accent color is remembered across restarts.

## [1.0.1] - 2026-10-28

### Changed
- Levi engine updates (PR #12).
- The release workflow uses actions that run on Node.js 24 and can publish a release from a manual run.

## [1.0.0] - 2026-10-28

First public release.

### Added

**Levi: connection engine**
- Native Rust engine linked into `yeager.exe`; no helper processes.
- WinDivert 2.2 driver embedded and unpacked automatically; nothing extra to install.
- Scope *All* (every outgoing HTTPS connection) or *Domain list* (only listed domains and their subdomains).
- Non-blocking packet loop and large driver queues for many parallel connections and heavy traffic.
- Never touches DNS (port 53) or Yeager's own encrypted DNS connections; no fake packets.
- Starts and stops in under two seconds without leaving processes or drivers behind.
- Standalone `levi.exe` command-line build for headless use.

**Erwin: TCP tuning**
- Congestion control choice: Auto, BBRv2, CUBIC, CTCP. Auto picks from measured ping, jitter and loss.
- Diagnose: measures throughput and latency under load per algorithm and suggests the best.
- Settings are backed up before the first change and restored on disable, exit or after a crash; "Restore Windows defaults".
- Runs independently of the engine and DNS.

**Hange: encrypted DNS**
- DNS over HTTPS with Cloudflare or Google, through a local cached resolver over HTTP/3 with HTTP/2 fallback.
- Windows' built-in DoH as the backup path, never plaintext DNS.
- Adapters configured through the IP Helper API; Windows certificate store trusted.
- "Check" button and `tools/test-dns.ps1` to verify encryption and leaks.

**App**
- Vietnamese and English interface with a language switch.
- Light/dark mode, accent color, system tray, connect on launch, start with Windows.
- The engine requires encrypted DNS: enabling the engine enables DoH, disabling DoH stops the engine.

**Documentation**
- Bilingual README, design document, license, third-party notices, disclaimer, privacy, security and contributing guides.

### Fixed
- "Restore Windows defaults" on the TCP page.

[Unreleased]: https://github.com/iamcino/Yeager/compare/v1.13.0...HEAD
[1.13.0]: https://github.com/iamcino/Yeager/compare/v1.12.0...v1.13.0
[1.12.0]: https://github.com/iamcino/Yeager/compare/v1.11.1...v1.12.0
[1.11.1]: https://github.com/iamcino/Yeager/compare/v1.11.0...v1.11.1
[1.11.0]: https://github.com/iamcino/Yeager/compare/v1.10.0...v1.11.0
[1.10.0]: https://github.com/iamcino/Yeager/compare/v1.9.1...v1.10.0
[1.9.1]: https://github.com/iamcino/Yeager/compare/v1.9.0...v1.9.1
[1.9.0]: https://github.com/iamcino/Yeager/compare/v1.8.0...v1.9.0
[1.8.0]: https://github.com/iamcino/Yeager/compare/v1.7.1...v1.8.0
[1.7.1]: https://github.com/iamcino/Yeager/compare/v1.7.0...v1.7.1
[1.7.0]: https://github.com/iamcino/Yeager/compare/v1.6.1...v1.7.0
[1.6.1]: https://github.com/iamcino/Yeager/compare/v1.6.0...v1.6.1
[1.6.0]: https://github.com/iamcino/Yeager/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/iamcino/Yeager/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/iamcino/Yeager/compare/v1.3.9...v1.4.0
[1.3.9]: https://github.com/iamcino/Yeager/compare/v1.3.8...v1.3.9
[1.3.8]: https://github.com/iamcino/Yeager/compare/v1.3.7...v1.3.8
[1.3.7]: https://github.com/iamcino/Yeager/compare/v1.3.6...v1.3.7
[1.3.6]: https://github.com/iamcino/Yeager/compare/v1.3.5..v1.3.6
[1.3.5]: https://github.com/iamcino/Yeager/compare/v1.3.4..v1.3.5
[1.3.4]: https://github.com/iamcino/Yeager/compare/v1.3.3..v1.3.4
[1.3.3]: https://github.com/iamcino/Yeager/compare/v1.3.2..v1.3.3
[1.3.2]: https://github.com/iamcino/Yeager/compare/v1.3.1..v1.3.2
[1.3.1]: https://github.com/iamcino/Yeager/compare/v1.3.0..v1.3.1
[1.3.0]: https://github.com/iamcino/Yeager/compare/v1.2.0..v1.3.0
[1.2.0]: https://github.com/iamcino/Yeager/compare/v1.1.14..v1.2.0
[1.1.14]: https://github.com/iamcino/Yeager/compare/v1.1.13..v1.1.14
[1.1.13]: https://github.com/iamcino/Yeager/compare/v1.1.12..v1.1.13
[1.1.12]: https://github.com/iamcino/Yeager/compare/v1.1.11..v1.1.12
[1.1.11]: https://github.com/iamcino/Yeager/compare/v1.1.10..v1.1.11
[1.1.10]: https://github.com/iamcino/Yeager/compare/v1.1.9..v1.1.10
[1.1.9]: https://github.com/iamcino/Yeager/compare/v1.1.8..v1.1.9
[1.1.8]: https://github.com/iamcino/Yeager/compare/v1.1.7..v1.1.8
[1.1.7]: https://github.com/iamcino/Yeager/compare/v1.1.6..v1.1.7
[1.1.6]: https://github.com/iamcino/Yeager/compare/v1.1.5..v1.1.6
[1.1.5]: https://github.com/iamcino/Yeager/compare/v1.1.4..v1.1.5
[1.1.4]: https://github.com/iamcino/Yeager/compare/v1.1.3..v1.1.4
[1.1.3]: https://github.com/iamcino/Yeager/compare/v1.1.2..v1.1.3
[1.1.2]: https://github.com/iamcino/Yeager/compare/v1.1.1..v1.1.2
[1.1.1]: https://github.com/iamcino/Yeager/compare/v1.1.0..v1.1.1
[1.1.0]: https://github.com/iamcino/Yeager/compare/v1.0.9..v1.1.0
[1.0.9]: https://github.com/iamcino/Yeager/compare/v1.0.8..v1.0.9
[1.0.8]: https://github.com/iamcino/Yeager/compare/v1.0.7..v1.0.8
[1.0.7]: https://github.com/iamcino/Yeager/compare/v1.0.6..v1.0.7
[1.0.6]: https://github.com/iamcino/Yeager/compare/v1.0.5..v1.0.6
[1.0.5]: https://github.com/iamcino/Yeager/compare/v1.0.4..v1.0.5
[1.0.4]: https://github.com/iamcino/Yeager/compare/v1.0.3..v1.0.4
[1.0.3]: https://github.com/iamcino/Yeager/compare/v1.0.2..v1.0.3
[1.0.2]: https://github.com/iamcino/Yeager/compare/v1.0.1..v1.0.2
[1.0.1]: https://github.com/iamcino/Yeager/compare/v1.0.0..v1.0.1
[1.0.0]: https://github.com/iamcino/Yeager/releases/tag/v1.0.0
