# Viktor flake report — yeager-levi-flake (test only)

Nonce: VKTFLAKE-20261208-ECE9
Gateway: 20261208T004521-ece9af (tier T1)
Branch: fix/levi-flake-restore — NO MERGE (merge/release are Cino's; coordinator merges corners next)

## Base (CP1)

- `git config user.name` = Cino, `git config user.email` = duongtheson@proton.me (read back, matches Author Guard; no overrides used)
- HEAD = 79a8cc1 (coordinator worktree, clean at base)
- Spec `levi-flake-fix-spec.md` sha256 = a6e95fa1caa32e77b33ccfe7ddf82b082c0cc528c2ae10742abb72ab50a19038 (prefix a6e95fa1 verified before reading)

## Change (CP2)

- File: `crates/levi/src/adaptive_emit.rs`, test `delay_only_applied_when_plan_delay_gt_zero` only. No production code touched.
- `git diff --stat`: 1 file, 24 insertions, 5 deletions.
- What changed (adapted from known-good commit 6d5558c, whose `git apply --check` context no longer applies; hunk verified line-identical to the 6d5558c diff):
  - Comment now says successive sends are spaced by at least the derived gap floor.
  - Added derivation comment + `tick` (TICK_NANOS = 1ms), `jitter_bound` = 31_250_000 ns (2 x 15.625 ms timer period: one period quantization + one period dispatch), `gap_floor` = delay - tick - jitter_bound = 27.75 ms, `total_floor` = delay*2 - tick - jitter_bound = 87.75 ms.
  - Total floor `Duration::from_millis(100)` -> `total_floor`; gap floor `Duration::from_millis(50)` -> `gap_floor`; messages now include the derived floor.
  - Zero-delay assertions, `wheel_scheduled() == 2`, fragment counts unchanged.

## Derivation summary

Due ticks are ceil-anchored at enqueue and fire only when floor(now) >= due_tick, so sends never precede enqueue + k*60 ms. The test timestamps at `send_fragment`, so measured gaps absorb OS wake/dispatch lateness: up to 1 ms tick phase + condvar overshoot up to the 15.625 ms Windows timer period + scheduler dispatch. Observed deficits (13.0/13.1 ms; 18.74 ms tail exceeding one period) force a two-period jitter bound of 31.25 ms. Floors 27.75 ms / 87.75 ms still prove real delay spacing, never near-instant sends. Build_reliability class of the original flake: T1 (test-mechanism timing assertion).

## Batteries (CP3) — in order, classify-before-rerun

1. Named solo battery: 20 consecutive `cargo test -p levi --offline delay_only_applied_when_plan_delay_gt_zero` — 20/20 PASS, 0 fail. No failure, so no classification triggered and no rerun-to-green occurred.
2. `cargo test -p levi --offline` — green: lib 61 passed / 0 failed / 0 ignored; api_contract 7 passed / 0 failed; total 68 passed, 0 failed, 0 ignored.
3. Full workspace `cargo test --offline` at default parallelism (Viktor-PC load leg) — green, exit code 0: common 6, erwin 17, hange 105 (+1 ignored), levi lib 61, levi api_contract 7, yeager 13; total 209 passed, 0 failed, 1 ignored (pre-existing hange ignore), plus empty doc-test binaries 0/0. No T1 or other failure to classify.

## Push (CP4)

- Commit: Cino <duongtheson@proton.me> via global config, no overrides (final HEAD + both-remote SHA verified at push time and recorded in the package handoff; intermediate push 825fdb4 was verified equal on both remotes before the report-finalization amend)
- origin (GitHub): branch fix/levi-flake-restore, ls-remote verified equal to gitlab at final push
- gitlab: branch fix/levi-flake-restore, ls-remote verified equal to origin at final push
- `ls-remote` equal on both: yes (verified post-push; exact SHAs in handoff)

## Classified items

None this run — all batteries green first pass; no reruns needed.
