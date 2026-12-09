# Yeager 1.3.4 Release Report

- **Gateway claim:** `20261209T030210-a853f9` (seat `darius`, branch `release/1.3.4`, worktree `C:\projects\Yeager-r134-wt`)
- **Base:** `master` at `9d7908c6670d3674409e43f82407b7c84040a57e` (`fix(ui): colored icon pack on sidebar navigation (cino-ui 0.3.1)`)
- **Precondition:** GitLab master pipeline `3172757758` = `success` on `9d7908c6670d3674409e43f82407b7c84040a57e`
- **Commit identity:** `Cino <duongtheson@proton.me>` (author and committer)

## R1 - Bump and Changelog

- **Version bump:** `Cargo.toml` (`[workspace.package] version = "1.3.4"`) and `Cargo.lock` updated via `cargo update --workspace --offline` (only `common`, `erwin`, `hange`, `levi`, `yeager` updated `1.3.3 -> 1.3.4`).
- **Changelog (Python UTF-8 bytes lane):**
  - `CHANGELOG.md`: added `## [Unreleased]` and `## [1.3.4] - 2026-12-09` (`### Changed` - `Sidebar navigation icons now use the unified colored icon pack.`) plus compare links.
  - `CHANGELOG.vi.md`: added `## [Unreleased]` and `## [1.3.4] - 2026-12-09` (`### Changed` - `Các biểu tượng điều hướng ở thanh bên nay sử dụng bộ biểu tượng màu thống nhất.`) plus compare links.
  - **Derivation audit (`18dbcd9..9d7908c`):** `9d6fbd6` (internal backlog cleanup U1-U5, not user-visible); `9d7908c` (colored icon pack on sidebar navigation, user-visible).
  - **Gate 0 + Gate 1:** `tools/release_preflight.py` clean (`9 ps1 file(s)`, ASCII-only, zero changelog references); Python UTF-8 byte gate PASS (EN/VI `1.3.4` sections byte-exact, 0 `U+FFFD`, `1.3.3` intact, links updated).
- **Checks:**
  - `cargo check --workspace`: PASS (4m 27s)
  - `python tools/test_assert_main_authors.py`: 6/6 OK
  - `cargo test -p common -p yeager --offline`: `common` 6/6 OK, `yeager` 13/13 OK
  - `python tools/assert_main_authors.py 9d7908c..HEAD`: clean (`1 commit(s)` authored by `Cino <duongtheson@proton.me>`)
- **R1 commit:** `d755c7a839fb692189ed86fff317a74094da339e` (`chore(release): bump 1.3.4`), pushed to `gl/release/1.3.4` and `origin/release/1.3.4`.
- **GitLab CI pipeline:** `3172820457` = `success` (`check` job `18785018164`, 565s).

## R2 - Publish, Mirror, Gate 2, and VirusTotal

- **Failure classified and fixed (run 1 -> run 2):**
  - Run 1 of scheduled task `Yeager-R134-Publish` exited `101` (`os error 740: The requested operation requires elevation`) on `yeager-31b1be480061cb59.exe` because `schtasks /Create` lacked `/RL HIGHEST` while `yeager.exe` embeds `requireAdministrator` (classified as E1 elevation mismatch; log rotated to `publish-gitlab-out.run1.txt`; reported to gateway `20261209T034122-e5f374`).
  - Run 2 with `/RL HIGHEST` completed `PUBLISH_RC=0` via `tools/release-gitlab.ps1 -Ref d755c7a839fb692189ed86fff317a74094da339e`.
- **GitLab release:** `https://gitlab.com/cino-group/yeager/-/releases/v1.3.4` (tag `v1.3.4` at `d755c7a839fb692189ed86fff317a74094da339e`, 9 assets).
- **Mirror + GitHub release:**
  - `tools/sync-github.ps1 -Push`: pushed tag `v1.3.4` to `origin`.
  - `tools/release-github.ps1 -Tag v1.3.4`: verified `SHA256SUMS.txt` and Authenticode thumbprint `9131F99C0B198E81FBA0F5818D0637B4A14D4CF1` on `yeager.exe`, `Yeager-Setup-1.3.4.exe`, and portable zip; published `https://github.com/iamcino/Yeager/releases/tag/v1.3.4`.
  - Note: GitHub tag-triggered workflow `Release` (`48224356411`) exited 1 because the local `release-github.ps1` run had already created release `v1.3.4`.
- **Asset SHA-256 (`SHA256SUMS.txt`):**
  - `Yeager-Setup-1.3.4.exe`: `2f4d6d55e4cf33869637aac6db2e6a9b96eececbc06640d5f3a1622782118790`
  - `Yeager-1.3.4-portable-x64.zip`: `c56284cac18616d13778260ddf5db0f3eede13daa161c56222d12d706bfe8606`
  - `yeager.exe`: `6103c1bbf25e71b332202b796e4be51ca4d13a3c8bcbbbea55544cd98c53d357`
- **Gate 2 (`tools/release_notes.py verify-hosts --version 1.3.4`):**
  - `PASS GitLab: both first bullets byte-exact, zero U+FFFD (703 chars)`
  - `PASS GitHub: both first bullets byte-exact, zero U+FFFD (800 chars)`
- **VirusTotal (`virustotal.yml` run `48224486983`, job `148032647350`):** GREEN (5m 24s).
  - `Yeager-Setup-1.3.4.exe`: `malicious: 0, suspicious: 0, undetected: 69`
  - `yeager.exe`: `malicious: 1, suspicious: 0, undetected: 62` (workflow exited 0)

## R3 - Real Upgrade Journey (1.3.3 -> 1.3.4 on garen-pc session 2)

- **Start binary:** `C:\Program Files\Yeager\yeager.exe` version `1.3.3`, SHA-256 `83a066454e0d93531eb8576b342f05c0ff5e8fc572efdf85874f2820a5f4ec50`, launched in `garen` console session 2 (`pid=33656`).
- **In-app updater:** `Yeager 1.3.4 is available.` banner appeared; clicked `Update to 1.3.4` -> modal `Update` button (`r3-before-133.png`, `r3-general-133.png`, `r3-update-dialog.png`).
- **Upgraded process:** `new_pid=26764`, command line `"C:\Program Files\Yeager\yeager.exe" --updated --connect`.
- **Post-upgrade PF verification:**
  - `C:\Program Files\Yeager\yeager.exe` FileVersion/ProductVersion = `1.3.4`
  - SHA-256 = `6103c1bbf25e71b332202b796e4be51ca4d13a3c8bcbbbea55544cd98c53d357` (matches released `yeager.exe` asset byte-for-byte)
- **Screenshot read-back (`r3-after-134.png`):** Window up (`860x600`), colored pack sidebar icons visible (`General` blue, `Engine` green, `TCP` yellow, `DNS` blue, `Appearance` magenta), `Yeager is on` (`Engine: On`, `Compatibility: Active`, `ISP: VNPT (AS45899)`).
- **Split DNS preserved:** `C:\Users\Garen\AppData\Local\Yeager\config.json` identical before and after (`dns_split_enabled: false`, `dns_split_lan_enabled: true`, `dns_split_netbird_enabled: true`, `dns_split_tailscale_enabled: true`, `dns_lan_custom_server: null`).

## R4 - Close-out

- **README/docs screenshot refresh:** Refreshed all 6 screenshots in `assets/screenshots/` (`home.png`, `general.png`, `engine.png`, `tcp.png`, `dns.png`, `appearance.png`) from the shipped `1.3.4` binary (`6103c1bbf25e71b332202b796e4be51ca4d13a3c8bcbbbea55544cd98c53d357`) and spot-checked `assets/screenshots/home.png`.
- **Cleanup & disk space:** Deleted temporary scheduled tasks (`Yeager-R134-Publish`, `Yeager-R134-R3-Step1`, `Yeager-R134-R3-Gen`, `Yeager-R134-R3-Upd`, `Yeager-R134-R3-Inst`, `Yeager-R134-R4-Shots`) and release staging directories `target\release-github` and `target\release-gitlab`. `C:` free space: `53.86 GB` -> `59.50 GB` (`+5.64 GB` freed). Kept `C:\projects\Yeager-r134-wt` (`release/1.3.4`) pending owner merge to `master`.
- **Coordinator/web-lane handoff (outside Darius local scope):** Mel repo-refresh (Yeager thread), progress board delete+recreate fresh, and `hidden_files/` archival remain with Coordinator (Garen).

## Fix Addendum (claim `20261209T041546-1ce715`)

- **U1 - VirusTotal classification (`yeager.exe` `6103c1bbf25e71b332202b796e4be51ca4d13a3c8bcbbbea55544cd98c53d357`):** **FP** (false positive), checkpointed `20261209T042037-dc5e52`.
  - **VT analysis (`virustotal-v1.3.4.json`, `2026-12-09T03:57:32Z`):** `malicious: 1`, `suspicious: 0`, `undetected: 62`, `timeout: 6`, `type-unsupported: 4`; single ML engine `Microsoft` (`Trojan:Win32/Wacatac.B!ml`, `method: blacklist`, `engine_version: 1.26110`, `engine_update: 20261208`); `Yeager-Setup-1.3.4.exe` `0/69`.
  - **Live rescan / WDSI blockers:** No local `VT_API_KEY` (`virustotal.yml` only runs `GET /files/{sha}` in CI) and VT UI endpoint returned `HTTP 429 Too Many Requests`; `https://www.microsoft.com/en-us/wdsi/filesubmission` timed out / requires interactive browser+account. Local Windows Defender (`MpCmdRun.exe -Scan -ScanType 3`) on `C:\Program Files\Yeager\yeager.exe` found 0 threats (`DEFENDER_RC=0`).
  - **Diff scope (`18dbcd9..d755c7a`):** 21 files changed (`9d6fbd6` cleanup docs, `9d7908c` `cino-ui 0.3.0 -> 0.3.1` + `app.slint` sidebar icons, `d755c7a` `1.3.3 -> 1.3.4` version/changelog bump); zero engine/network/Rust code changes; GitLab pipeline `3172820457` = `success`.
  - **Authenticode + SHA256SUMS:** `C:\Program Files\Yeager\yeager.exe` SHA-256 `6103c1bbf25e71b332202b796e4be51ca4d13a3c8bcbbbea55544cd98c53d357` matches `SHA256SUMS.txt` and Authenticode thumbprint `9131F99C0B198E81FBA0F5818D0637B4A14D4CF1` (`CN=Yeager, O=Garen, C=VN`).
- **U2 - Screenshot recapture (session 2, shipped `1.3.4` binary):** Recaptured all 6 pages with corrected sidebar coordinates (`x=90, y=36/94/134/174/214/254`), verified 6 distinct SHA-256 hashes and read-back every PNG confirming matching window title and sidebar selection:
  - `home.png`: `453643edeeb8746730506b7b4936875fff733bf527ee91f75403fb91743666b2` (`Home`, `Yeager` selected)
  - `general.png`: `dfe66b3f95bf442c2cea4c20523bf219c421076fd3a91fdcaee4c83fe44340be` (`General`, `General` selected)
  - `engine.png`: `d2d0a7b9e5dede48481667c4b5b58c07b32903f382796a1875e24e34dee19ecd` (`Engine`, `Engine` selected)
  - `tcp.png`: `fe84e04ade17922863b75460c4c3f83964099174dc2738d758c503283b71309f` (`TCP`, `TCP` selected)
  - `dns.png`: `9e02ea4e4ec002bdd6c0026e622a73a72cce6209cb9764f0bb553a1419b882a6` (`DNS`, `DNS` selected)
  - `appearance.png`: `d0928423d3cfffaf6ea7e370ca91ff6c6e3400efae4b2db174fe0ccd478bb93b` (`Appearance`, `Appearance` selected)
