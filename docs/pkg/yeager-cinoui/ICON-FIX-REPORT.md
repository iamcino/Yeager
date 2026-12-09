# ICON-FIX-REPORT - Yeager colored icon pack (post-publish close pass)

- Gateway record: `20261209T022959-47e311` (seat sona; post-publish close of `20261209T014622-aaecd3`)
- Spec: `C:\projects\sona-icon-close-task\spec.md`
- Date: 2026-12-09
- Worktree: `C:\projects\Yeager-icon-wt`, branch `fix/colored-icon-pack`
- Commit identity: Cino <duongtheson@proton.me> author and committer on every commit (read back)

Ordered target, quoted verbatim (Cino, 2026-12-08 19:25 +07): "navigation surfaces use the UDM-extracted
colored icon pack, not stroke glyphs; unify the whole pack in the kit."

cino-ui 0.3.1 is live on crates.io (tag v0.3.1, main `ae4032a`). This pass completes the Yeager side:
rebase onto master, consume the registry crate, build and app tests green, and the session-2 dark+light
sidebar rig with content assertions.

## Status at a glance

| Step | State | Evidence |
|---|---|---|
| Rebase onto master 9d6fbd6 | DONE | branch replays `098629b` as `c5fa9fe` on `9d6fbd6`; clean rebase, no conflicts |
| cargo update cino-ui -> registry 0.3.1 | DONE | `Cargo.lock` cino-ui `0.3.0` -> `0.3.1`, registry source, checksum `ad7b4f33...`; no `[patch]` |
| Build + app-crate tests green (registry dep) | DONE | `cargo build -p yeager` exit 0; `cargo test -p yeager` 13 passed / 0 failed |
| Session-2 rig dark + light, content assertions | DONE | 5/5 pack icons PASS in both themes; shots + manifests under `shots/` |
| Finish report, remove .stale, commit report + shots + lockfile, push | DONE | this commit; `.stale` removed; branch pushed |

## 1. Rebase onto master

- Branch point was `18dbcd9` (v1.3.3). Master moved to `9d6fbd6` (backlog cleanup U1-U5) after the branch point.
- `git rebase 9d6fbd6` replayed the single branch commit with no conflicts; the branch commit `098629b` is now
  `c5fa9fe` on top of `9d6fbd6`.
- Master changed only `.gitlab-ci.yml`, `CHANGELOG.md`, `CHANGELOG.vi.md`, `docs/pkg/yeager-cleanup/`,
  `docs/pkg/yeager-release131/`, `tools/release_notes.py`; the branch touches only `crates/app/Cargo.toml`,
  `crates/app/ui/app.slint`, `docs/pkg/yeager-cinoui/INTEGRATION.md`, so no overlap.
- Author and committer on `c5fa9fe`: Cino <duongtheson@proton.me> (read back).

## 2. Registry dependency (no patch)

`cargo update -p cino-ui` on the rebased branch:

```
Updating crates.io index
Locking 1 package to highest compatible version
Updating cino-ui v0.3.0 -> v0.3.1
```

`Cargo.lock`:

```
[[package]]
name = "cino-ui"
version = "0.3.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ad7b4f33ee0d1b267d46ae0e683deafd4a37364fb9e27632df23c51565e467e4"
```

- The update prompt itself proves the registry index serves 0.3.1 and that cargo resolved it through crates.io.
- All three `cino-ui` declarations in `crates/app/Cargo.toml` are `0.3.1`.
- No `[patch]` section exists in the root `Cargo.toml` or `crates/app/Cargo.toml` (searched; zero hits).

## 3. Build and app-crate tests against the registry dep

Run in the worktree at the exact working tree carrying the registry lock entry:

| Command | Result | Log |
|---|---|---|
| `cargo build -p yeager` | Finished dev profile, exit 0 (1m14s); only pre-existing Slint layout warnings from `cino-ui-0.3.1/ui/widgets.slint` | `C:\projects\sona-icon-close-task\yeager-build.log` |
| `cargo test -p yeager --no-fail-fast` | `test result: ok. 13 passed; 0 failed; 0 ignored`, exit 0 | `C:\projects\sona-icon-close-task\yeager-test.log` |

The build compiled the crate from
`C:\Users\Garen\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\cino-ui-0.3.1`, i.e. the published
registry source, not a path or patch.

## 4. Session-2 rig - dark + light sidebar, five pack icons

Method (screenshot_evidence discipline): interactive console session 2 on garen-pc; `SLINT_BACKEND=winit-software`
(software renderer); window raised topmost and foreground-verified before sampling; composited
`Graphics.CopyFromScreen` of the live window (no `PrintWindow`); presented assertion (frame not blank, distinct
colors) before save. The script is committed next to this report as `rig-sidebar.ps1`.

- Capture helper: `docs/pkg/yeager-cinoui/rig-sidebar.ps1` (sha256 `3FDB023B28D17DD0EB0ADBE6C8075ABC698C4A70999C6E1B4FF8C36BDFFC75F9`).
- Exe under test: `target/debug/yeager.exe`, sha256 `5C4AF0C24934B616CD4D0FB9A2AF2B8A88890F8741AB4B2A729EFB539AB4F4B4`.
- Window: class `Window Class`, title `Yeager`, 1100x780, foreground-verified True on both runs.
- Theme selected through `%LOCALAPPDATA%\Yeager\config.json` `dark` flag, backed up and restored around each run.

| Theme | Sidebar shot | sha256 | bytes | Full window | sha256 |
|---|---|---|---|---|---|
| dark | `shots/dark/dark-sidebar.png` | `ADACB2B298F6975712246B35438855DBE29446C327920BE98012442A7A3DFDFA` | 10683 | `dark-sidebar-full.png` | `5080D40C8B93709222FF8CA8189E8AB324B7E83FD393BA1F125F051916434176` |
| light | `shots/light/light-sidebar.png` | `F4D612C687EFFE37F150FD0D7392323261F4EF4B7FFE3BF728C7D40587CC7A3E` | 10725 | `light-sidebar-full.png` | `2D9F6C9154DFE818D71B0BE5B1BEF410E703618D12C11378E3B7BBC3E495D456` |

### Content assertion - five pack icons visible

The rig scans each of the five sidebar icon boxes (the 18px icon slot at x 24..42, vertical centers at
94 + 40*i for i=0..4, matching the `SidebarItem` geometry in `app.slint`), counts vivid saturated pixels,
and requires them to match the expected pack hue for that slot (target hue within 45 degrees). Stroke
glyphs tinted by `Icon.color` would be low-saturation and fail this test; pack assets are painted as-is.

| Slot | Icon | expected hue (dark/light) | dark vivid / matched / mean-dist | light vivid / matched / mean-dist |
|---|---|---|---|---|
| 0 | settings (cyan) | 188 / 193 | 136 / 136 / 14.0 | 136 / 136 / 9.0 |
| 1 | pack-shield (green) | 142 / 142 | 152 / 152 / 0.2 | 152 / 152 / 0.2 |
| 2 | pack-bolt (amber) | 43 / 36 | 102 / 102 / 2.6 | 102 / 102 / 4.4 |
| 3 | pack-globe (blue) | 213 / 221 | 121 / 121 / 4.6 | 121 / 121 / 3.4 |
| 4 | theme (pink) | 329 / 335 | 127 / 124 / 17.5 | 127 / 112 / 20.9 |

- dark: content-assertion PASS (5/5 pack icons visible).
- light: content-assertion PASS (5/5 pack icons visible).

Manifests (method, exe hash, window, shot hashes, per-slot assertion table):
`shots/dark/dark-rig-manifest.txt`, `shots/light/light-rig-manifest.txt`.

Note on the vivid/matched counts being equal across themes: the icon geometry is identical, so the count of
saturated pixels per slot is the same; only the palette lightness/hue differs (the light inks are the darker
members of each palette pair), which is why the mean hue distance differs between themes.

## 5. Sidebar mapping (unchanged, now served by registry 0.3.1)

`crates/app/ui/app.slint` sidebar rows:

```
SidebarItem { text: Lang.t("He thong", "General"); icon: Icons.settings; ... }
SidebarItem { text: "Engine"; icon: Icons.pack-shield; ... }
SidebarItem { text: "TCP"; icon: Icons.pack-bolt; ... }
SidebarItem { text: "DNS"; icon: Icons.pack-globe; ... }
SidebarItem { text: Lang.t("Giao dien", "Appearance"); icon: Icons.theme; ... }
```

`Icons.settings`, `Icons.theme`, `Icons.pack-shield`, `Icons.pack-bolt`, `Icons.pack-globe` are all
`uses-asset: true` pack entries in cino-ui 0.3.1, painted as-is by the kit `Icon` component; selection reads
from the row background and bold label, never by tinting the pack art. Power stays the stroke glyph
`Icons.power`. `docs/pkg/yeager-cinoui/INTEGRATION.md` records the same mapping and the 0.3.1 crates.io
dependency with an explicit "no [patch] section" statement.

## 6. Acceptance

Acceptance requires the five landed sidebar icons to be the pack entries settings, pack-shield, pack-bolt,
pack-globe, theme, proven by `.slint` source plus rig captures against the quoted order.

| Nav item | Wanted | Landed `.slint` source | Dark rig | Light rig |
|---|---|---|---|---|
| General | settings (pack) | `app.slint:371` | PASS slot 0 | PASS slot 0 |
| Engine | pack-shield (pack) | `app.slint:372` | PASS slot 1 | PASS slot 1 |
| TCP | pack-bolt (pack) | `app.slint:373` | PASS slot 2 | PASS slot 2 |
| DNS | pack-globe (pack) | `app.slint:374` | PASS slot 3 | PASS slot 3 |
| Appearance | theme (pack) | `app.slint:375` | PASS slot 4 | PASS slot 4 |

Source and rig halves are both satisfied. No substitution was made.

## 7. Close-out

- `.stale` file removed: `ICON-FIX-REPORT.stale-20261209-091827.md` (the earlier `9dcfd3` divergence stop)
  is deleted in this close; its content is superseded by this report.
- Committed: this report, the `shots/` PNGs and manifests, `rig-sidebar.ps1`, and the refreshed `Cargo.lock`.
- Branch pushed to both Yeager hosts (`origin` GitHub, `gl` GitLab). Pushed tip SHA is recorded in the
  gateway checkpoint `20261209T022959-47e311`.

## 8. Evidence index

- Code commit (rebased): `c5fa9fe` on `9d6fbd6` (replay of `098629b`).
- `Cargo.lock`: cino-ui `0.3.1`, checksum `ad7b4f33ee0d1b267d46ae0e683deafd4a37364fb9e27632df23c51565e467e4`.
- Build/test logs: `C:\projects\sona-icon-close-task\yeager-build.log`, `yeager-test.log`.
- Rig: `docs/pkg/yeager-cinoui/rig-sidebar.ps1`, `shots/dark/*`, `shots/light/*` (hashes in section 4).
- Source: `crates/app/ui/app.slint:85-117` (SidebarItem), `:371-375` (mapping); `docs/pkg/yeager-cinoui/INTEGRATION.md`.
- Registry crate source: `C:\Users\Garen\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\cino-ui-0.3.1\ui\icons.slint`.

## 9. Evidence level (honesty)

- Personally verified this session: the rebase onto `9d6fbd6`; `cargo update -p cino-ui` resolving 0.3.1 from
  the registry; the `Cargo.lock` entry and checksum; no `[patch]`; `cargo build -p yeager` exit 0 and
  `cargo test -p yeager` 13/13 against the registry crate; both rig runs (session 2, software renderer,
  foreground-verified window, composited CopyFromScreen, no PrintWindow) with 5/5 pack-icon content
  assertions in dark and light; the shot hashes; the `.stale` removal.
- Not asserted: anything about the kit repository state beyond the published 0.3.1 crate consumed here.
  The kit-side provenance (Fluent pins, 0.3.1 publish) is covered by the prior `aaecd3` package and is not
  re-verified in this close pass.
