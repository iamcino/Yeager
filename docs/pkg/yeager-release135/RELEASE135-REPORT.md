# Yeager 1.3.5 release report

## Status: IN PROGRESS (R1 green, R2 next)

## Continuation session (claim 20261209T180409-33249b)
- Claimed, heartbeat lease ok, claim-id.txt read back exact.
- CP1: GitLab branch cino/darius-release-135 tip f2289c4 (bump dba99b2). Pipeline 3176458217 SHA f2289c4 status success (job check success). R1 CLOSED green at exact SHA.

## Attempt-4 history (superseded: host key now provisioned)
## Status: STOPPED at R1 (FAIL: GitLab push blocked)

- CP0 posted: gw id 20261209T174849-4b3eea (claimed ec70fa, lease renewed).
- R1 bump commit: dba99b2 (Cino <duongtheson@proton.me>, author+committer), version 1.3.5, CHANGELOG EN+VI [1.3.5] 2026-12-10, Cargo.lock refreshed.
- release_preflight: clean. assert_main_authors cdb706b..HEAD: clean (1 commit).
- Pushed to GitHub origin: cino/darius-release-135 OK.
- GitLab push (needed for the pipeline) FAILED, verbatim:

```
Host key verification failed.
fatal: Could not read from remote repository.
Please make sure you have the correct access rights
and the repository exists.
```

Cause: this seat's HOME is C:\Users\Garen\agy-seats\darius, which has no GitLab known_hosts entry. I did not work around the SSH host-key check. No pipeline exists, so R1 is not green. R2-R4 not started. Master not touched.
Also: rust toolchains live in C:\Users\Garen\.rustup (I set RUSTUP_HOME for cargo update only).

## Attempt7 R2 start
- 01:13 +07 claim 20261209T181114-9e9e6e claimed, heartbeat sent; state verified: 5b6e484/f2289c4/dba99b2, no v1.3.5 tag.


## Attempt8 CP-R2a
- 01:2x claim 20261209T181916-fe1c7f claimed, claim-id.txt read back exact. Report file had been renamed .stale by runner; restored from git HEAD f44ab98.
- Prior dry run (attempt7) is dead: dryrun.txt ends at 'Compiling polycool' (last write 01:15:46), no release-gitlab result. Rerunning foreground: python tools\release-gitlab.py -Repo . -Ref dba99b2 -DryRun > dryrun8.txt

## Attempt9 R2 start
- Time 01:31:59 +07:00. Claim 20261209T182904-f7a648 (claimed, lease renewed by heartbeat). Verified state: tip 25c3ed0 over f44ab98 over 5b6e484, no v1.3.5 tag. Attempt8 heartbeat lines at 01:24 and 01:26:16 (~2 min cadence) were in .stale rename; DELIVERABLE_STABLE killed it.
- Plan: CP-R2a dry run (python -u tools\release-gitlab.py -Repo . -Ref dba99b2 -DryRun) via foreground 30s poll loop, log dryrun9.txt.

## Attempt10 R2 start (2026-12-10 01:43 local)
- Claim 20261209T184057-5f45ed (claimed, heartbeat lease ok). Resume state verified: git log db4d918 / 25c3ed0 / f44ab98; no v1.3.5* tags.
- Attempt9 facts: 30s heartbeat cadence lines 01:33:02, 01:33:34, 01:34:05, 01:34:36, 01:35:06, 01:35:37, 01:36:07, 01:36:39; dryrun9 incomplete (ended at Testing / compiling skrifa); RUNNER-FAIL PermissionError(13) at 01:36:46 (digest() caught only FileNotFoundError); runner patched by coordinator, sha256 EA4EE373D0A558422282A3BA701EEB66CBCE28598585B86E5C1CD68565066017.
- Report restored from HEAD after runner .stale rename (stale files not committed).
- Note: gw calls show intermittent ssh_dispatch_run_fatal timeouts to 100.99.99.9:2025 but succeed after retry.
