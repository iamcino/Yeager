# Yeager unwind package - remove panic-abort (UNWIND-REPORT)

Order: `C:\projects\sona-unwind-task\spec.md` (spec sha256
`7D7239349B76B8DF617F5EE7F9AE230767D2BA042BDF636EBF8CF41D77C8E6F3`).
Base: `origin/master` == `gl/master` == `6a99ee72babf470b1d2f89960e4fe80c34eb3920`.
Branch: `cino/sona-yeager-panic-unwind`.
Commit identity: Cino <duongtheson@proton.me> (author and committer; `git config` read-back verified).
Tier: ordinary (build config only; no installer/updater/signing surface). One check layer: green build + green tests + behavior probe.

## Verdict

PASS on the requested change and on the verification. The only source change is the removal of
`panic = "abort"` from `[profile.release]` in the root `Cargo.toml`; `opt-level = "z"`, `lto = true`,
`codegen-units = 1`, `strip = true` are unchanged. A panic in the release build now unwinds and can
be caught, instead of aborting the process.

Measured release artifact: `yeager.exe` **11,639,296 -> 15,120,384 bytes** (+3,481,088 B, +29.9081%).
The increase is the unwind tables that `panic = "unwind"` requires; this is the accepted cost of the
owner-approved profile (size profile C minus panic-abort).

## Divergence vs the spec text (recorded, not substituted)

One item in the verification text does not match how Cargo and the release profile actually behave.
It is recorded here rather than silently replaced or quietly claimed as proof.

**The spec's negative case, as written, is non-discriminating.** The spec says: "a deliberate panic in
a test harness unwinds (`catch_unwind` observes it) instead of aborting the process - proves unwind is
actually in effect, not just the config line removed." Reality: Cargo force-compiles test and bench
targets with `panic=unwind` regardless of `[profile.release] panic`. I ran the spec's probe at the
baseline (`panic = "abort"`): a `catch_unwind` integration test under `cargo test --release` **passed**
(exit 0) even with abort set in the release profile. It passes after the change too. Therefore the
test-harness probe cannot distinguish the two states and does not prove anything about the release
artifact on its own.

I did not substitute silently. I kept and recorded the spec-method result (both sides pass), and added
a **profile-bound** negative case that actually observes the release artifact's panic strategy: a
temporary release binary that calls `catch_unwind` around a deliberate panic.

- Baseline (`panic = "abort"`): the release probe **aborts**, exit code `-1073740791`
  (`0xC0000409`), no `catch_unwind` result. Panic did not unwind.
- After (line removed): the release probe prints `RESULT=UNWIND_OBSERVED` and exits 0. Panic unwound
  and was caught.

Both temporary probes were deleted before commit; the committed tree changes only the root `Cargo.toml`.
Nothing else in the spec diverged: the profile keys matched, the base was current master on both hosts,
and the build/tests were green.

## U1 - what changed (exact diff)

```diff
 [profile.release]
 opt-level = "z"
 lto = true
 codegen-units = 1
-panic = "abort"
 strip = true
```

`git diff --stat`: `Cargo.toml | 1 -` (1 file changed, 1 deletion). `Cargo.lock` is unchanged.
No other tracked file is modified.

## U2 - before/after exe size (measured on garen-pc)

Both sides: cold `cargo build --release` in the worktree, default parallelism, same toolchain
(`cargo 1.99.1`, `rustc 1.99.1`). The baseline build is current master with `panic = "abort"`; the
after build is master plus the single removed line. The measured `yeager.exe` was copied to the task
dir (`C:\projects\sona-unwind-task\{baseline,after}\`) and is not committed (repo-size hygiene).

| | baseline (panic=abort) | after (unwind) | delta |
|---|---:|---:|---:|
| `yeager.exe` bytes | 11,639,296 | 15,120,384 | +3,481,088 |
| delta % | | | **+29.9081%** |
| build exit | 0 | 0 | |
| build elapsed | 555.4 s (9m14s) | 588.8 s (9m48s) | |

- baseline exe sha256 `e0c512ad95ff9f638fb9f1dafd249b0adf0ddfd589f284dcbd19f7149be9fbea`
- after exe sha256 `bf340e24504ba2b364be7d5152292b279552305a19f7ed8364122f5a6b58f3ec`

Cross-check: the baseline byte count (11,639,296) exactly equals the landed size-package artifact from
`docs/pkg/yeager-size/SIZE-REPORT.md` (same renderer, same `panic="abort"`), confirming the build is
reproducible for this tree. A canonical rebuild from the final delivery tree (temp probes removed)
finished with exit 0 and produced the same after bytes and sha256 (`after-clean-build.txt`), so the
measured binary is the binary of the commit under test.

## U3 - build and tests

### Build
- Baseline: `cargo build --release` -> exit 0, 555.4 s (`evidence/baseline-build.log`, `.exit.txt`).
- After: `cargo build --release` -> exit 0, 588.8 s (`evidence/after-build.log`, `.exit.txt`).
- The only warnings are the known Slint layout warnings from `cino-ui 0.3.2` `ui/widgets.slint:90`
  (non-fatal, present at baseline too).

### Tests (touched scope)
- `cargo test --locked --workspace --exclude levi` -> **exit 0, 141 passed, 1 ignored, 0 failed**,
  321.9 s (`evidence/tests.log`, `.exit.txt`). Breakdown: `common` 6, `erwin` 17, `hange` 105
  (+1 ignored), `yeager` 13.
- `--locked` confirms `Cargo.lock` matches the tree (no dependency change).
- `levi` is excluded exactly as the current release pipeline (`tools/release-gitlab.py`) and the size
  package do, because of a documented, load-sensitive timing flake
  (`docs/pkg/yeager-corners/CLAUDE-CORNERS-REPORT.md`). No `levi` code is touched here.
- The spec says "full battery at gate only"; this is the touched-scope unit/integration run, not the
  full journey.

## U3 - negative case (proves unwind is in effect)

Local only, never wired into CI (per the Cino rule 2026-12-10 01:51). Full text in
`evidence/negative-case-summary.txt`.

### A. Spec's stated method - test-harness `catch_unwind`
- Baseline (`panic="abort"`): `cargo test --release -p common --test unwind_negative_case` -> **PASS**
  (exit 0, `evidence/baseline-negative-case.log`, `.exit.txt`).
- After (unwind): same -> **PASS** (exit 0, `evidence/after-testharness-negative-case.log`, `.exit.txt`).
- Result: **non-discriminating** (Cargo compiles test targets with unwind). Recorded as a divergence;
  not used as the proof.

### B. Corrected profile-bound probe - release binary
A temporary `crates/common/src/bin/unwind_probe.rs` built with `cargo build --release -p common --bin
unwind_probe` (so it uses the real `[profile.release]`), then run:

| state | observed | exit code | meaning |
|---|---|---:|---|
| baseline `panic="abort"` | panic message only, no catch result | `-1073740791` = `0xC0000409` | process aborted; panic did not unwind |
| after (line removed) | `RESULT=UNWIND_OBSERVED` | 0 | `catch_unwind` observed the panic; unwind active |

Logs: `evidence/baseline-probe-build.log`, `evidence/baseline-probe-run.txt`,
`evidence/after-probe-run.txt`.

## Evidence index (`docs/pkg/yeager-unwind/`)

- `UNWIND-REPORT.md` (this file).
- Preflight / identity: `evidence/preflight.txt`.
- Sizes: `evidence/baseline-sizes.txt`, `evidence/after-sizes.txt`; canonical rebuild
  `evidence/after-clean-build.txt` (+ `.log`).
- Builds: `evidence/baseline-build.log`, `.exit.txt`; `evidence/after-build.log`, `.exit.txt`.
- Tests: `evidence/tests.log`, `.exit.txt`.
- Negative case: `evidence/negative-case-summary.txt`; `evidence/baseline-negative-case.log`,
  `.exit.txt`; `evidence/after-testharness-negative-case.log`, `.exit.txt`;
  `evidence/baseline-probe-build.log`, `.exit.txt`; `evidence/baseline-probe-run.txt`;
  `evidence/after-probe-run.txt`.

The two measured `yeager.exe` binaries are kept in `C:\projects\sona-unwind-task\{baseline,after}\`
and are not committed.

## Gate and land (for the coordinator / Darius)

- Ordinary tier; Sona authored, so Darius gates (authorship independence kept).
- Skill pins present in the order: build_reliability v9 (`71259f3f`), author_guard_discipline v3
  (`004ddd6b`), spec_writing v7 (`f2b95e6d`).
- First checkpoint content: commit pushed with before/after exe sizes and the negative-case result
  (see claim file `C:\projects\sona-unwind-task\UNWIND-CLAIM-sona.md`).
- Land: squash/author-rewrite to master (GitLab primary), FF GitHub mirror; read-back proof is
  ls-remote tips equal on both hosts plus CI green at the landed SHA. No release; release timing is
  Cino's word separately.
- The one-item divergence above is a spec-text issue in the verification method, not a defect in the
  change. The change itself is fully proven by the profile-bound probe.

## Open items

- Gate by Darius (ordinary tier), then owner-word land and release timing.
- `cargo build --release` on this machine is not CPU-timed in this report (fresh-worktree cold builds
  were 9m14s baseline / 9m48s after); the spec's ~10 machine-minute estimate per build is consistent.
