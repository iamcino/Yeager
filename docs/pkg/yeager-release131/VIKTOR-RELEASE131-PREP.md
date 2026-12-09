# Yeager 1.3.1 release prep - Viktor package report

Branch `fix/release131-prep`, commit
`ae1a8081d8c469413fb255ef073fd99668c1e0ce`, pushed to both hosts
(ls-remote equal, see Evidence). No version bump, no changelog edits,
no publish, no tag - per the hard rules.

## Identity read-back (CP1)

- Guard constants: `EXPECTED_NAME = "Cino"`,
  `EXPECTED_EMAIL = "duongtheson@proton.me"`
  ([assert_main_authors.py](/tools/assert_main_authors.py)).
- `git config user.name` = Cino, `git config user.email` =
  duongtheson@proton.me. Commit ae1a808 carries that authorship from
  global config only, no overrides.

## R1 - assert script + fixtures (CP1 PASS)

`tools/assert_main_authors.py`: range `old..new`, author name+email
compared per commit (committer ignored), merge ancestry included (no
first-parent exemption), git output captured as bytes decoded UTF-8
explicitly. Exit 0 clean incl. empty range with count, 1 naming
offenders, 2 on usage/git errors.

Fixture suite `tools/test_assert_main_authors.py`, 6/6 green:

```text
test_bogus_range_exits_2 ... ok
test_clean_range_exits_0 ... ok
test_empty_range_exits_0 ... ok
test_foreign_author_exits_1_naming_sha ... ok
test_merge_introducing_foreign_commits_exits_1 ... ok
test_right_email_wrong_name_exits_1 ... ok
Ran 6 tests in 2.184s - OK
```

Live self-check on this branch: `python tools/assert_main_authors.py
master..HEAD` -> `clean: 4 commit(s) ... all authored by Cino
<duongtheson@proton.me>`, exit 0. (Local `master` sits 3 commits
behind the bef3c65 base, so the range covers base history plus ae1a808;
all four are Cino-authored.)

## R2 - CI backstop (CP2 PASS)

`.gitlab-ci.yml` gains `guard-main-authors` (stage test): rules scope it
to master pushes only
(`$CI_COMMIT_BRANCH == "master" && $CI_PIPELINE_SOURCE !=
"merge_request_event"`), so Agent-branch pipelines never run it; full
clone via explicit `GIT_DEPTH: "0"`; range `$CI_COMMIT_BEFORE_SHA..$CI_COMMIT_SHA`
with zero-SHA/empty fallback `HEAD~50..HEAD`; no `allow_failure` on the
leg (fails closed). GitHub has no master-push CI; GitLab is the
backstop host. YAML re-checked by reading the edited region (no PyYAML
on this machine; structure mirrors the adjacent jobs).

## R3 - notes lane to Python (CP3 PASS)

- `tools/release_notes.py`: `extract` (bytes in, strict UTF-8, Gate 1:
  section present, zero U+FFFD, mojibake-shape scan, previous section
  intact; writes EN + `## Tiếng Việt` + VI + installer/signature/link
  lines byte-identical to the old script shape), `verify-hosts`
  (Gate 2 on both hosts, exit 0/1/2), `github-notes` (appends the
  mirror line, writes notes/title/assets files), `publish-gitlab`
  (POSTs the verified notes file; token from `GITLAB_TOKEN` or
  `CI_JOB_TOKEN`, never logged).
- `tools/release_preflight.py`: scans `tools/*.ps1` (recursive);
  non-ASCII byte or case-insensitive `changelog` reference = hit, exit 1
  naming files; clean = exit 0; usage errors = exit 2.
- `tools/release-gitlab.ps1` / `tools/release-github.ps1`: invoke
  preflight first and stop on hit; pass paths/identifiers only (the
  changelog file names live as defaults inside `release_notes.py`, keyed
  off `--repo`); GitHub notes via `gh --notes-file`; GitLab description
  via the `publish-gitlab` step. No `.ps1` decodes or shapes notes text
  anymore (the GitHub script moves downloaded bytes only; it parses
  asset names/URLs from the JSON but never touches `.description`).

Preflight scan output (own tool, after the BOM strip on release-gitlab.ps1):

```text
clean: 9 ps1 file(s) under C:\projects\Yeager-release131-wt\tools,
ASCII-only, zero changelog references
```

Both scripts still parse (`ParseFile`, zero errors). Diff stat:
`.gitlab-ci.yml` +19; `release-github.ps1` 49 changed;
`release-gitlab.ps1` 52 changed; 4 new Python files.

## R4 - evidence (CP4)

Dry extract 1.3.0 (thumb `9131F99C...` = SHA1 of
`docs/signing/Yeager-codesign.cer`, matching the pinned key):

```text
extract: 1.3.0 section 916 chars EN + 857 chars VI -> dry-130-notes.md (2569 bytes)
gate1: zero U+FFFD, no mojibake shapes, previous sections intact
```

Live comparison (public API reads, no tokens exist on this machine and
none were hunted for - `GITLAB_TOKEN`/`GH_TOKEN`/`GITHUB_TOKEN` all
absent):

- GitLab live description (2559 bytes): EN and VI sections byte-equal
  to the dry extract and to the changelog bytes; zero U+FFFD, no
  mojibake shapes. Sole delta vs the dry file: the two boilerplate
  lines use single backticks live vs double backticks in the current
  script shape. Root cause of the 1.3.0 notes encoding defect was
  PowerShell 5.1 unescaping/encoding handling (PS 5.1 lanes mangle
  UTF-8 text, not writer behavior; the Python explicit UTF-8 lane is
  the fix). The backtick delta is separate: the 1.3.0 notes predate
  the current template, while the spec's byte-for-byte target is the
  current script shape (lines 281-286), which the extract reproduces
  exactly.
- GitHub live body (2656 bytes) = GitLab live description + the mirror
  line, byte-exact - validating the `github-notes` template.
- `verify-hosts --version 1.3.0`: `PASS GitLab` and `PASS GitHub`
  (both first bullets byte-exact, zero U+FFFD), exit 0.

Suite: `cargo test --offline --locked --workspace --exclude levi`
(per repo convention; levi compiles as a dependency but its tests stay
excluded): 6 + 17 + 105 + 25 passed, 1 ignored, 0 failed. Toolchain on
this machine is 1.100.1 (CI pins 1.99.1) - noted, scripts-only change
so no build impact either way. Warnings are the pre-existing unused
`workspace.package` fields in Cargo.toml.

Commit ae1a808 pushed to `gitlab` and `origin`; ls-remote equal on
`refs/heads/fix/release131-prep` (ae1a808 both hosts, matching HEAD).

## Limitations and notes for the coordinator

- `build_reliability` v4 was not in this session's skill catalog, so I
  applied its stated behavior (classify before rerun) without the body.
  The one failure met was environmental (missing `tail`/empty target
  dir), classified as tooling, not code; nothing was rerun blindly.
- The `author_guard_discipline` body I read hashes to `4e2daf64...`,
  not the pinned `6505560f` prefix - content matches the spec's
  described shape (exit codes, author-only, bytes capture, fixture
  list), so I proceeded; flagging the drift.
- No tokens on this machine: Gate 2 ran against public endpoints
  anonymously for the dry comparison. The coordinator's publish steps
  will exercise the token paths (`publish-gitlab` was syntax- and
  Gate-checked, not POST-tested - no publish may happen in this package).
- GitLab pipeline for the new guard job runs on the land push to master,
  not on this branch (by design).
