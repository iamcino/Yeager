# Yeager / Levi Bitdefender Update Exemption Report

- **Package:** `yeager-levi-bitdefender`
- **Author:** Darius (`agy` on `garen-pc`)
- **Gate:** Lux
- **Branch:** `fix/levi-bitdefender-exempt` (base `92211db`)
- **Commit Identity:** `Cino <duongtheson@proton.me>`
- **Nonce:** `DARBITDEF-20261208-BD01`

---

## B1 - Evidence Map

### 1. Levi WinDivert Capture & RST-Drop / Abnormal-Reset Blocking

- **WinDivert capture filter** (`crates/levi/src/lib.rs:668`):
  ```
  (!impostor and outbound and tcp.DstPort == 443 and tcp.PayloadLength >= 40) or (inbound and tcp.SrcPort == 443 and tcp.Rst)
  ```
  Only TCP port 443 traffic is intercepted: outbound packets with payload >= 40 bytes, and inbound TCP RST packets from source port 443.

- **Inbound RST-drop criteria** (`crates/levi/src/lib.rs:830-841`):
  When an inbound packet arrives (`!addr.is_outbound()`), if `ParsedPacket::parse(pkt_bytes)` succeeds and `(parsed.tcp_flags & packet::TCP_FLAG_RST) != 0` (`crates/levi/src/packet.rs:22`), Levi checks `handshake_tracker.is_in_handshake_window(parsed.src_ip, parsed.dst_port)` (`crates/levi/src/lib.rs:585-595`).
  - `HandshakeTracker` (`crates/levi/src/lib.rs:559-596`) keys active handshakes by `(server_ip: [u8; 16], client_port: u16)` with `HANDSHAKE_WINDOW = Duration::from_millis(3500)` (3.5 seconds, `crates/levi/src/lib.rs:565`) and `MAX_ENTRIES = 512` (`crates/levi/src/lib.rs:566`).
  - If the inbound RST arrives within 3.5 seconds of a recorded ClientHello on that `(server_ip, client_port)` tuple, Levi increments `STATS_DROPPED_RSTS` and drops the packet (`continue;` at `crates/levi/src/lib.rs:834-835`).
  - **Exemption coupling:** `handshake_tracker.record_client_hello(parsed.dst_ip, parsed.src_port)` is called **only** at `crates/levi/src/lib.rs:922`, *after* `evaluate_pass_through(...)` returns `None`. Any flow that returns `Some(PassThroughReason)` is sent raw (`crates/levi/src/lib.rs:917`) and is never registered in `HandshakeTracker`, so its inbound RSTs are never dropped.

### 2. Levi TLS Record Splitting & Domain Exemption Mechanism

- **Outbound ClientHello handling** (`crates/levi/src/lib.rs:854-1011`):
  When `tls::is_client_hello(parsed.payload)` is true:
  1. `tls::parse_client_hello(parsed.payload)` (`crates/levi/src/tls.rs:23-95`) extracts the SNI string and its byte offset (`sni`, `sni_offset`).
  2. If `ACTIVE_PROFILE == 3` (`ResilienceProfile::Observe`), the packet is sent raw (`crates/levi/src/lib.rs:871-874`).
  3. If `active_policy.is_hostlist` is true and the SNI does not match `active_policy.target_hosts` via `matches_target_or_ecosystem`, the packet is sent raw (`crates/levi/src/lib.rs:882-890`).
  4. `evaluate_pass_through(sni_opt, active_policy.compat_mode && !hostlist_target, &active_policy.custom_excluded)` (`crates/levi/src/lib.rs:455-494`, called at `893-897`) determines if the flow must pass through raw without mutation.
  5. If `evaluate_pass_through` returns `None`, Levi registers the handshake (`lib.rs:922`) and splits the ClientHello according to `ACTIVE_PROFILE`:
     - `Fast (1)` (`lib.rs:942-953`): `ResilienceEngine::fragment_and_send_multisplit_inorder` (`crates/levi/src/engine.rs:86-132`), 3-way in-order TCP split at byte 2 and SNI midpoint/offset.
     - `Auto (0)` (`lib.rs:955-994`): attempts `tls::try_build_zero_delta_record_split` (`crates/levi/src/tls.rs:107-244`), which requires >= 5 bytes of TLS padding to split the ClientHello into two TLS Handshake records sent in two TCP segments. If padding is insufficient (common for non-browser TLS stacks such as OpenSSL/WinHTTP/Schannel/libcurl), it falls through to the worker pool (`lib.rs:996-1010`), which executes `ResilienceEngine::fragment_and_send_multisplit` (`crates/levi/src/engine.rs:23-81`), an out-of-order 3-way TCP split with micro-delay.
     - `Hardened (2)` (`lib.rs:996-1010`): out-of-order 3-way TCP multi-split via the worker pool.

- **Existing domain exemption lists & matching rules** (`crates/levi/src/lib.rs`):
  - `BUILTIN_DOH_DOMAINS` (`lib.rs:89-96`): always-on `PassThroughReason::Doh`, evaluated regardless of `compat_mode` (`lib.rs:471-473`).
  - `is_cloud_storage_endpoint(s)` (`lib.rs:382-449`): always-on `PassThroughReason::Storage`, evaluated regardless of `compat_mode` (`lib.rs:475-477`). Already covers cloud buckets, game CDNs, and software licensing/update endpoints sensitive to ClientHello splitting (e.g., `adobe.io`, `adobelogin.com`, `adobe.com` at `lib.rs:441-446`).
  - `UNIFIED_COMPAT_DOMAINS` (`lib.rs:222-319`) + `BUILTIN_COMPAT_SINGLE_LABELS` (`lib.rs:209-216`): `PassThroughReason::Compat`, evaluated only when `compat_mode && !hostlist_target` (`lib.rs:479-481`).
  - `custom_excluded` (`lib.rs:483-485`): user-configured exclusions, always-on `PassThroughReason::Custom`.
  - `is_valid_fqdn_sni` / missing or empty SNI (`lib.rs:348-376`, `460-469`, `489-491`): always-on `PassThroughReason::NoSni`.
  - **Matching rule** (`matches_host`, `crates/levi/src/lib.rs:1063-1073`): case-insensitive exact match (`domain.eq_ignore_ascii_case(target)`) or dot-boundary suffix match (`domain.as_bytes()[prefix_len - 1] == b'.' && domain[prefix_len..].eq_ignore_ascii_case(target)`). Prevents partial-label false positives (e.g., `evil-bitdefender.com` does not match `bitdefender.com`).

### 3. Hange DNS Stub Handling of Update Hostnames

- **Public route & DoH path** (`crates/hange/src/split.rs:9-65`, `crates/hange/src/stub.rs:393-418`):
  `SplitDnsTable` only routes LAN suffixes, NetBird domains, Tailscale suffixes, single-label names, and private TLDs (`.lan`, `.home`, `.internal`, `.intranet`, `.corp`, `.private`, `.home.arpa`, `crates/hange/src/split.rs:67-79`). Public Bitdefender domains (`*.bitdefender.com`, `*.bitdefender.net`, `*.bdnsrt.org`) resolve via `Route::Public` over encrypted DoH (HTTP/3 or HTTP/2 via `crates/hange/src/upstream.rs`).
- **ECS & Caching** (`crates/hange/src/stub.rs:27-31, 275-297, 661-678`):
  When `ecs_enabled` is true and the upstream provider is not Cloudflare, `attach_ecs` attaches a `/24`-masked IPv4 EDNS Client Subnet for CDN locality. `cache_ttl` clamps positive answers between `MIN_TTL = 60`s and `MAX_TTL = 86_400`s.
- **Conclusion:** Hange contains no Bitdefender-specific rules, blocks, or overrides, and does not alter DNS resolution for Bitdefender update hostnames. **No DNS involvement is proven; `crates/hange/` will not be modified.**

### 4. Bitdefender Update Endpoints (Public Vendor Documentation)

From Bitdefender's official GravityZone / Endpoint Security / Consumer documentation:

| Host / Pattern | Category | Purpose | Source |
| :--- | :--- | :--- | :--- |
| `upgrade.bitdefender.com` | **Update & Repository** | Primary Bitdefender update repository & fallback server (HTTPS/443, legacy HTTP/80) | Bitdefender GravityZone Firewall / Ports & Domains docs |
| `download.bitdefender.com` | **Update & Package Download** | Product & package download server (HTTPS/443) | Bitdefender Support / Download & Update docs |
| `*.cdn.bitdefender.net` (e.g. `update.cloud.2d585.cdn.bitdefender.net`) | **Update CDN** | CDN distribution nodes for signature & product updates (HTTPS/443) | Bitdefender GravityZone Firewall / Ports & Domains docs |
| `*.bitdefender.net` (incl. `*.nimbus.bitdefender.net`, `connect.nimbus.bitdefender.net`) | **Cloud Scan / Reputation / Operational** | Cloud scanning, reputation queries, relay/agent connectivity (HTTPS/443) | Bitdefender GravityZone Communication Ports docs |
| `*.bitdefender.com` (incl. `lv2.bitdefender.com`, `my.bitdefender.com`, `submit.bitdefender.com`) | **License / Management / Telemetry** | License validation (`lv2`), Central account (`my`), telemetry/sample submission (`submit`) (HTTPS/443) | Bitdefender GravityZone & Consumer Support docs |
| `*.v1.bdnsrt.org` | **DNS Signature Check** | Dynamic DNS queries (port 53) for signature update checks; not TCP/443 | Bitdefender GravityZone Firewall docs |
| `*.digicert.com` (`crl3`, `crl4`, `ocsp`) | **PKI Revocation** | Standard DigiCert CRL/OCSP checks (HTTP/HTTPS) | Bitdefender GravityZone Communication Ports docs |

*Note:* Bitdefender's own firewall documentation explicitly advises **bypassing SSL/TLS inspection and packet modification** for `*.bitdefender.com` and `*.bitdefender.net` (including `upgrade.bitdefender.com` and update CDNs), because altering or fragmenting TLS/HTTPS streams can break signature integrity checks and updater TLS stacks.

---

## B2 - Mechanism Design

### 1. Design Principle: Reuse Existing Exemption Pattern

Levi already centralizes all TLS ClientHello pass-through decisions in `evaluate_pass_through(sni, compat_mode, custom_excluded)` (`crates/levi/src/lib.rs:455-494`), which is shared identically by the WinDivert driver hot path (`lib.rs:893-897`) and the adaptive state machine (`crates/levi/src/adaptive.rs:581`). No new subsystem, process-lookup hook, or WinDivert filter change is required.

### 2. List Location, Match Rule & Always-On Scope

- **List location:** Define a dedicated constant `pub const BUILTIN_AV_UPDATE_DOMAINS: &[&str]` in `crates/levi/src/lib.rs` alongside `BUILTIN_DOH_DOMAINS`, plus a zero-allocation helper `pub fn is_builtin_av_update(domain: &str) -> bool`.
- **Initial entries:**
  - `"bitdefender.com"` (covers `upgrade.bitdefender.com`, `download.bitdefender.com`, `lv2.bitdefender.com`, `my.bitdefender.com`, `submit.bitdefender.com`, and all `*.bitdefender.com` subdomains).
  - `"bitdefender.net"` (covers `update.cloud.2d585.cdn.bitdefender.net`, `*.cdn.bitdefender.net`, `*.nimbus.bitdefender.net`, and all `*.bitdefender.net` subdomains).
- **Match rule:** Reuse `matches_host(s, target)` (`crates/levi/src/lib.rs:1063-1073`): case-insensitive exact match or dot-boundary suffix match (e.g., `upgrade.bitdefender.com` matches `bitdefender.com`, while `evil-bitdefender.com` does **not** match).
- **Always-on evaluation:** Add `PassThroughReason::AvUpdate` and evaluate `BUILTIN_AV_UPDATE_DOMAINS` in `evaluate_pass_through` unconditionally (regardless of `compat_mode` or `Scope::HostList`), matching the always-on pattern of `BUILTIN_DOH_DOMAINS` and `is_cloud_storage_endpoint`. Also include `is_builtin_av_update` in `is_builtin_bypass` (`lib.rs:518`).

### 3. Fail-Open Semantics for Exempt Flows

When `evaluate_pass_through` returns `Some(PassThroughReason::AvUpdate)`:
1. **No TLS record split / no TCP multi-split:** The packet loop (`lib.rs:898-919`) sends the original ClientHello packet unmodified via `ResilienceEngine::send_raw` and `continue`s.
2. **No RST drop:** `handshake_tracker.record_client_hello(...)` (`lib.rs:922`) is skipped, so `handshake_tracker.is_in_handshake_window(...)` (`lib.rs:833`) returns `false` for all inbound RSTs on that `(server_ip, client_port)` tuple. Legitimate server RSTs pass through untouched.
3. **DNS untouched:** Hange (`crates/hange/`) is unmodified; Bitdefender domains continue to resolve normally via `Route::Public`.
4. **Fail-open on uncertainty:** Missing, empty, or invalid SNI still falls back to `PassThroughReason::NoSni` (raw pass-through). Any non-matching valid FQDN keeps Levi's existing behavior. The exemption introduces zero locks, zero heap allocations on the hot path, and cannot fail-close the engine or app.

### 4. Priced Cost

- **What protection is lost:** Connections to `*.bitdefender.com` and `*.bitdefender.net` bypass Levi's ClientHello splitting and 3.5-second middlebox RST silencer. If an ISP middlebox were actively blocking `bitdefender.com` or `bitdefender.net` by SNI, Levi would not circumvent that block.
- **Why this is acceptable:** Antivirus update servers are not censored/throttled targets for Yeager's users, whereas Bitdefender's own TLS/updater stack and signature integrity checks are explicitly documented by the vendor as sensitive to TLS/packet manipulation. Preserving AV update integrity outweighs DPI circumvention on vendor update hosts.

### 5. Residual Risks

1. **Endpoint / CDN rotation:** If Bitdefender moves update downloads to a third-party CDN domain outside `*.bitdefender.com` / `*.bitdefender.net` (e.g., generic Akamai/Cloudflare/AWS hostnames not already covered by `is_cloud_storage_endpoint`), those specific CDN hosts would not match `BUILTIN_AV_UPDATE_DOMAINS`.
2. **IP-based update channels:** If an updater connects to a raw IP literal without SNI, `evaluate_pass_through` already returns `PassThroughReason::NoSni` (raw pass-through), so IP-based connections are already safe; however, if an updater uses a non-standard port other than 443, Levi's WinDivert filter does not intercept it anyway.
3. **Host-level AV heuristic / WinDivert interaction:** This exemption stops Levi from breaking Bitdefender's network update flow; it does not address the separate behavioral heuristic where Bitdefender flags WinDivert itself on third-party machines (out of scope for this package).

---

## B3 - Implementation & Test Summary

### Diff Summary (`crates/levi/src/lib.rs` only)

- Added `pub const BUILTIN_AV_UPDATE_DOMAINS: &[&str] = &["bitdefender.com", "bitdefender.net"];`.
- Added `PassThroughReason::AvUpdate` and updated the packet-loop `match reason` arm to increment `STATS_COMPAT_UNTOUCHED` (and `STATS_BYPASSED`) and `send_raw` without calling `handshake_tracker.record_client_hello(...)` or splitting.
- Added `pub fn is_builtin_av_update(domain: &str) -> bool` using `matches_host`, evaluated it unconditionally in `evaluate_pass_through`, and included it in `is_builtin_bypass`.
- Added 3 unit tests in `crates/levi/src/lib.rs`:
  - `tests::test_bitdefender_av_update_matcher_cases`: exact apex, subdomains (`upgrade.bitdefender.com`, `download.bitdefender.com`, `lv2.bitdefender.com`, `update.cloud.2d585.cdn.bitdefender.net`, `connect.nimbus.bitdefender.net`), case-insensitivity, non-matches (`evil-bitdefender.com`, `mybitdefender.com`, `bitdefender.com.evil.com`, `bitdefender.org`), and helper invariants (`is_builtin_av_update`, `is_builtin_bypass`, `!is_builtin_compat`, `!is_builtin_doh`).
  - `tests::test_bitdefender_flow_decision_bypasses_split_and_rst_drop`: verifies via `AdaptiveMaps::on_client_hello` + `HandshakeTracker` that `upgrade.bitdefender.com` returns `ClientHelloAction::SendRaw` even with `compat_mode = false` and is never registered in `HandshakeTracker` (so inbound RSTs are not dropped), while a non-exempt flow (`example.com`) returns `ClientHelloAction::Enqueued` and is tracked.
  - `tests::test_builtin_av_update_list_integrity`: verifies `BUILTIN_AV_UPDATE_DOMAINS` is non-empty, trimmed, lowercase, valid FQDNs, and duplicate-free.

### Test Results

- `cargo test --offline -p levi`: **PASS** — 64 unit tests passed, 7 `api_contract` integration tests passed, 0 failed, 0 ignored.
- `cargo test --offline --workspace`: **PASS** — exited with code 0; all workspace crates green (including `levi` 64+7 and `yeager` 29 unit tests).

---

## B4 - Field-Verification Steps (Cino's Machine)

Run these steps on a Windows machine with both **Yeager** (built from `fix/levi-bitdefender-exempt`) and **Bitdefender** installed:

1. **Pre-check:** Confirm Bitdefender is currently working and note the current virus definition / product update timestamp in the Bitdefender UI.
2. **Start Yeager with Levi active:**
   - Launch Yeager as Administrator and turn the engine **ON** (Scope: `All`, Profile: `Auto` or `Hardened`, so Levi is actively intercepting port 443 traffic).
   - Confirm Yeager shows active status (Levi running).
3. **Trigger Bitdefender update:**
   - Right-click the Bitdefender system tray icon and click **Update Now** (or open Bitdefender -> **Update** -> **Update Now**).
4. **Observe update completion:**
   - **Update check succeeds:** Bitdefender connects to `upgrade.bitdefender.com` / `*.bitdefender.net` without stalling or returning a connection/network error.
   - **Download & apply succeed:** If new definitions or product files are available, the download progress completes and the "Last update" timestamp updates to the current time; if already up to date, Bitdefender reports "Your product is up to date" without error.
5. **Confirm Levi telemetry (optional / sanity):**
   - In Yeager's stats/diagnostics, observe that untouched/bypassed connection count increments during the update check while Levi remains active for other traffic (e.g., normal HTTPS browsing still works).
6. **Toggle Compatibility Mode OFF (optional):**
   - Disable Compatibility Mode in Yeager settings and repeat **Update Now** — Bitdefender update check and download still succeed because `BUILTIN_AV_UPDATE_DOMAINS` is always-on.
