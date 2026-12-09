# Yeager backlog cleanup report

- Gateway claim: `20261209T011414-c2ca4e`
- Base: `master` `18dbcd91aa7ead700477f1cc76c237573f0d0499` (v1.3.3)
- Branch: `fix/backlog-cleanup`
- Identity read-back: `git config user.name` = `Cino`, `git config user.email` = `duongtheson@proton.me`

## U1 - CI author-guard fallback (Darius P2-1)

- Decision: **(a) tighten - fail closed when `CI_COMMIT_BEFORE_SHA` is empty or all-zero**, instead of guessing `HEAD~50..HEAD`.
- Evidence & rationale:
  - Running `python tools/assert_main_authors.py HEAD~50..HEAD` on `master` (`18dbcd9`) exited `1` because `master` contains historical pre-policy commits within the last 50 commits (`839b26b` by `Cino <bmt.cino@gmail.com>`, `fbe456b` by `Garen <garen@yeager.local>`, `9d49b9e` by `Shen <shen@house>`, etc.; only the top 11 commits `79a8cc1..18dbcd9` carry `Cino <duongtheson@proton.me>`).
  - On `master` pushes (normal push and force-push), GitLab populates `CI_COMMIT_BEFORE_SHA` with the previous `master` tip SHA. GitLab sends all-zero `0000000000000000000000000000000000000000` on `master` only for non-push pipelines (web/API/schedule) or first-ever repo push (already past). Guessing `HEAD~50..HEAD` both fails on historical pre-policy commits today and would silently miss >50-commit pushes.
  - Updated `.gitlab-ci.yml` (`guard-main-authors` and header comment) so empty or `^0+$` `CI_COMMIT_BEFORE_SHA` prints a named message and exits `1`.
- Acceptance probes (local run of exact `.gitlab-ci.yml` PowerShell script logic):
  - Empty `CI_COMMIT_BEFORE_SHA=''`: printed `author-guard: CI_COMMIT_BEFORE_SHA is empty or all-zero (''); failing closed instead of guessing a fallback range`, `exit 1` (`probe1_rc=1`).
  - All-zero `CI_COMMIT_BEFORE_SHA='0000000000000000000000000000000000000000'`: printed `author-guard: CI_COMMIT_BEFORE_SHA is empty or all-zero ('0000000000000000000000000000000000000000'); failing closed instead of guessing a fallback range`, `exit 1` (`probe2_rc=1`).
  - Valid clean range `79a8cc1..18dbcd91aa7ead700477f1cc76c237573f0d0499`: printed `clean: 10 commit(s) in range 79a8cc1..18dbcd91aa7ead700477f1cc76c237573f0d0499, all authored by Cino <duongtheson@proton.me>`, `exit 0` (`probe3_rc=0`).
  - Deliberate-break probe `839b26b~1..18dbcd91aa7ead700477f1cc76c237573f0d0499` (non-Cino author inside range): printed `foreign author: 839b26b6c5ee33f37ae2a32f9bf7a37b97118975 by Cino <bmt.cino@gmail.com>` and `foreign author: fbe456b4d4e27fc4588e84a2596d4284cb848462 by Garen <garen@yeager.local>`, `exit 1` (`probe4_rc=1`).
  - Fixture suite `python tools/test_assert_main_authors.py`: `Ran 6 tests in 5.523s - OK` (`exit 0`).
- Commit: `70c95f2a4ea887672bf10804a42d3b81cb1ab50f` (pushed to `origin` and `gl`).

## U2 - release_notes footer parity (Darius P2-2)

- Change: `tools/release_notes.py` `compose_notes()` updated from double backticks (```` `` ````) to single backticks (`` ` ``) for `setup`, `yeager.exe`, `thumb`, `Yeager-codesign.cer`, and `levi.exe`.
- Acceptance:
  - Ran `python tools/release_notes.py extract --version 1.3.3 --repo C:\projects\Yeager-cleanup-wt --setup Yeager-Setup-1.3.3.exe --thumb 9131F99C --blob-base https://github.com/iamcino/Yeager/blob/master --out <out>` before (`814 bytes`) and after (`804 bytes`).
  - Unified diff before vs after showed only the two footer paragraph lines changed (-10 bytes from 5 double-to-single backtick pairs); Gate 1 passed (`gate1: zero U+FFFD, no mojibake shapes, previous sections intact`).
  - Footer bytes (`480` bytes):
    ```text
    b'\n---\n\nRun `Yeager-Setup-1.3.3.exe` to install, or unzip the portable build and run `yeager.exe` as administrator. Requires Windows 11 or Windows Server 2022, x64.\n\nSigned with the Yeager code signing certificate, thumbprint `9131F99C` (`Yeager-codesign.cer` in this release). `levi.exe` is not part of this release.\n\n[Changelog](https://github.com/iamcino/Yeager/blob/master/CHANGELOG.md) \xc2\xb7 [Nh\xe1\xba\xadt k\xc3\xbd thay \xc4\x91\xe1\xbb\x95i](https://github.com/iamcino/Yeager/blob/master/CHANGELOG.vi.md)\n'
    ```
  - `python -m py_compile tools/release_notes.py` exited `0`; `python tools/release_preflight.py tools` output `clean: 9 ps1 file(s) under C:\projects\Yeager-cleanup-wt\tools, ASCII-only, zero changelog references` (`exit 0`).
- Commit: `7b0c846f7026a0b9da6713491d814d1c3227e328` (pushed to `origin` and `gl`).

## U3 - Viktor prep doc root-cause correction (Darius P2-3)

- Change: `docs/pkg/yeager-release131/VIKTOR-RELEASE131-PREP.md` lines 105-111 updated so the root-cause claim names the proven mechanism: PowerShell 5.1 unescaping/encoding handling (PS 5.1 lanes mangle UTF-8 text, not writer behavior; the Python explicit UTF-8 lane is the fix), while keeping the separate note that the 1.3.0 backtick delta predated the current template.
- Acceptance: `git diff docs/pkg/yeager-release131/VIKTOR-RELEASE131-PREP.md` shows only that paragraph updated; no other doc changes.
- Commit: `48fd50213cbf386f1638162cec8f087412044b73` (pushed to `origin` and `gl`).

## U4 - Changelog compare-links + VI category headings

- Change (Python explicit UTF-8 lane only):
  - `CHANGELOG.md` and `CHANGELOG.vi.md`: extended link definitions at bottom to all 30 released versions (`1.3.3` down to `1.0.1` using `https://github.com/iamcino/Yeager/compare/v<prev>..v<curr>`, and `1.0.0` using `https://github.com/iamcino/Yeager/releases/tag/v1.0.0`).
  - `CHANGELOG.vi.md`: migrated all Vietnamese category headings (`### Thay đổi`, `### Đã sửa`, `### Sửa lỗi`, `### Đã thêm`, `### Thêm`, `### Bổ sung`) to Keep-a-Changelog English names (`### Changed`, `### Fixed`, `### Added`). All bullet text kept byte-identical.
- Acceptance gates:
  - Python byte-gate (`u4_gate.py`):
    - `PASS byte-gate: CHANGELOG.md (23378B, 30 versions, 125 bullets, 0 U+FFFD)`
    - `PASS byte-gate: CHANGELOG.vi.md (27634B, 30 versions, 125 bullets, 0 U+FFFD)`
    - `PASS parity: EN == VI per-version top-level bullet counts across all 30 versions; all bullets byte-identical to HEAD`
    - `PASS links: 30/30 version headings have link definitions (1.3.3..1.0.1 compare, 1.0.0 tag)`
  - `python C:\projects\house-tools\changelog_tool.py check CHANGELOG.vi.md --pair CHANGELOG.md`: findings reduced from 90 to 10 (0 unknown category findings, 0 missing compare link findings; remaining 10 are pre-existing historical em-dash/tone/1.1.2-order findings in untouched bullet lines).
  - `python tools/release_notes.py extract --version 1.3.3 ...`: `extract: 1.3.3 section 134 chars EN + 141 chars VI -> ... (800 bytes)` and `gate1: zero U+FFFD, no mojibake shapes, previous sections intact`.
- Commit: `286473c630c2b2e8d4d5f1d5aa76d6526fbf4bcd` (pushed to `origin` and `gl`).

## U5 - Stale branch audit (report only, no deletion)

- `origin/feat/cino-ui-integration` (tip `72f6f83a11c7df8da6fd7f132c4c5d48b482e43a`, also `gl/feat/cino-ui-integration` at `72f6f83`):
  - Commits in `master..origin/feat/cino-ui-integration`: 5 commits (`72f6f83`, `0d3ab93`, `df29413`, `bba03da`, `e17a5c0`).
  - Squash equivalence: `git diff --stat 6dd6f16..72f6f83` is empty (0 files changed) - `master` commit `6dd6f16` (`feat(ui): full cino-ui integration (theme, icons, chrome, widgets)`) is a byte-identical squash of the branch tip. `git diff --stat master..72f6f83` touches only 4 version/changelog files (`CHANGELOG.md`, `CHANGELOG.vi.md`, `Cargo.toml`, `Cargo.lock`) reflecting the later `1.3.2 -> 1.3.3` release bump at `18dbcd9`.
  - Verdict: **SAFE-DELETE** (both `origin/feat/cino-ui-integration` and `gl/feat/cino-ui-integration`).

- `gl/garen/yeager-1110` (tip `bc4c38cbf1dcc4ce61b567907ac5ec5e0ded650d`; absent on `origin`, present only on `gl`):
  - Commits in `master..gl/garen/yeager-1110`: 1 commit (`bc4c38c fix(levi): remove the WinDivert service record check at engine start; release 1.1.10`).
  - Squash/content equivalence: `bc4c38c` removed `ensure_windivert_service_record` from `crates/levi/src/lib.rs` and bumped version/changelogs to `1.1.10`. In `master`, `ensure_windivert_service_record` is absent from `crates/levi/src/lib.rs`, `v1.1.10` was released via `2529141` (`3fb9be4`), and `master` is at `1.3.3` (`18dbcd9`). The `293 files` delta in `git diff --stat master..gl/garen/yeager-1110` is solely `master` advancing from `1.1.9`/`1.1.10` to `1.3.3`.
  - Verdict: **SAFE-DELETE** (`gl/garen/yeager-1110`).
