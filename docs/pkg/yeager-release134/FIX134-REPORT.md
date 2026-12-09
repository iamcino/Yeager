# Yeager 1.3.4 Fix Package Report

- **Gateway claim:** `20261209T041546-1ce715` (seat `darius`, worktree `C:\projects\Yeager-r134-wt`, branch `release/1.3.4`)
- **Spec:** `C:\projects\darius-r134-task\fix134-spec.md`
- **Commit identity:** `Cino <duongtheson@proton.me>` (author and committer; `assert_main_authors.py 9d7908c..HEAD` clean, 3 commits)
- **Push:** `gl/release/1.3.4` and `origin/release/1.3.4` at `4810e6b7a47fcc3320d1b5104847e6f16d93e558` (master, tags, and releases untouched)
- **GitLab CI pipeline:** `3172966685` = `success` (`check` job `18785987578`, 906s, `https://gitlab.com/cino-group/yeager/-/pipelines/3172966685`)

## U1 - VirusTotal Classification (`yeager.exe`)

- **Verdict:** **FP** (False Positive) - checkpointed at CP1 `20261209T042037-dc5e52`.
- **Target hash:** `6103c1bbf25e71b332202b796e4be51ca4d13a3c8bcbbbea55544cd98c53d357`
- **VirusTotal analysis (`virustotal-v1.3.4.json`, `2026-12-09T03:57:32Z`):**
  - `yeager.exe`: `malicious: 1`, `suspicious: 0`, `undetected: 62`, `timeout: 6`, `type-unsupported: 4`
  - Flagged engine: `Microsoft` (`category: malicious`, `result: Trojan:Win32/Wacatac.B!ml`, `method: blacklist`, `engine_version: 1.26110`, `engine_update: 20261208`)
  - `Yeager-Setup-1.3.4.exe` (`2f4d6d55e4cf33869637aac6db2e6a9b96eececbc06640d5f3a1622782118790`): `malicious: 0`, `suspicious: 0`, `undetected: 69`, `type-unsupported: 4` (`2026-12-09T03:56:00Z`)
- **Rescan / WDSI blockers & local Defender check:**
  - VT live rescan blocker: `VT_API_KEY` is not present locally (only in GitHub Actions `secrets.VT_API_KEY`, where `tools/virustotal/scan.py` only queries `GET /files/{sha}`); unauthenticated VT UI endpoint (`https://www.virustotal.com/ui/files/...`) returned `HTTP 429 Too Many Requests`.
  - Microsoft WDSI blocker: `https://www.microsoft.com/en-us/wdsi/filesubmission` timed out on HTTP request and requires interactive browser/CAPTCHA/account submission.
  - Local Windows Defender scan (`MpCmdRun.exe -Scan -ScanType 3 -File "C:\Program Files\Yeager\yeager.exe"`): `found no threats` (`DEFENDER_RC=0`).
- **Diff-scope evidence (`git diff --stat 18dbcd9..d755c7a`):**
  - `21 files changed, 649 insertions(+), 107 deletions(-)` across 3 commits (`9d6fbd6` backlog cleanup docs, `9d7908c` `cino-ui 0.3.0 -> 0.3.1` + `crates/app/ui/app.slint` sidebar icon names, `d755c7a` `1.3.3 -> 1.3.4` version/changelog bump).
  - Zero changes to engine, network, or Rust `.rs` source files; GitLab pipeline `3172820457` = `success`.
- **Authenticode & SHA256SUMS match:**
  - `C:\Program Files\Yeager\yeager.exe` SHA-256 `6103c1bbf25e71b332202b796e4be51ca4d13a3c8bcbbbea55544cd98c53d357` matches `SHA256SUMS.txt` (`yeager.exe`).
  - Authenticode signer thumbprint: `9131F99C0B198E81FBA0F5818D0637B4A14D4CF1` (`CN=Yeager, O=Garen, C=VN`).
- **Rationale tokens:** single ML engine (`!ml`), Authenticode signed, green pipeline `3172820457`, `Yeager-Setup-1.3.4.exe` 0/69, icon/version/changelog-only diff scope, local Defender clean.

## U2 - Screenshot Recapture (Session 2, Shipped `1.3.4` Binary)

- **Root cause of prior defect (`b0f7a65`):** `r4-refresh-shots.ps1` clicked `y = 155, 200, 245, 290, 335` which missed the actual `860x600` sidebar item y-centers (`36, 94, 134, 174, 214, 254`).
- **Recapture (`fix134-shots.ps1` in session 2, `pid=26764`, `860x600`):** 6 distinct SHA-256 hashes, all 6 PNGs read back and verified:

| File | Window Title | Sidebar Selected | Page Content Read-Back | SHA-256 |
| --- | --- | --- | --- | --- |
| `assets/screenshots/home.png` | `Home` | `Yeager` | `Yeager is on`, Status list (`Engine: On`, `Scope: All`, `Transport profile: Auto`, `Compatibility: Active`, `Untouched: 229 connections`, `Encrypted DNS: Auto (local DNS)`) | `453643edeeb8746730506b7b4936875fff733bf527ee91f75403fb91743666b2` |
| `assets/screenshots/general.png` | `General` | `General` | Startup (`Connect on launch`, `Start with Windows`), Updates (`Current version 1.3.4`), About (`Version: 1.3.4`, `Developer: Cino`, `GitHub: github.com/iamcino/Yeager`) | `dfe66b3f95bf442c2cea4c20523bf219c421076fd3a91fdcaee4c83fe44340be` |
| `assets/screenshots/engine.png` | `Engine` | `Engine` | `DNS for the engine` (`Encrypted DNS (DoH): On`), `Compatibility Mode`, `Scope`, `Transport profile` | `d2d0a7b9e5dede48481667c4b5b58c07b32903f382796a1875e24e34dee19ecd` |
| `assets/screenshots/tcp.png` | `TCP` | `TCP` | `TCP tuning`, `Low latency`, `TCP congestion control` (`In use: CUBIC`, `Automatic` selected) | `fe84e04ade17922863b75460c4c3f83964099174dc2738d758c503283b71309f` |
| `assets/screenshots/dns.png` | `DNS` | `DNS` | `Encrypted DNS (DoH)` toggles, `Split DNS` section (`New feature: Split DNS`, `Split DNS` toggle) | `9e02ea4e4ec002bdd6c0026e622a73a72cce6209cb9764f0bb553a1419b882a6` |
| `assets/screenshots/appearance.png` | `Appearance` | `Appearance` | `Display` (`Dark mode`), `Language` (`English`), `Accent color` (`Main color` swatches) | `d0928423d3cfffaf6ea7e370ca91ff6c6e3400efae4b2db174fe0ccd478bb93b` |

- **Amendments & push:** Amended [RELEASE134-REPORT.md](file:///C:/projects/Yeager-r134-wt/docs/pkg/yeager-release134/RELEASE134-REPORT.md) with Fix Addendum, committed `4810e6b7a47fcc3320d1b5104847e6f16d93e558` (`Cino <duongtheson@proton.me>`), `assert_main_authors.py 9d7908c..HEAD` clean (3 commits), pushed to `gl` and `origin` `release/1.3.4`, GitLab pipeline `3172966685` = `success`.
