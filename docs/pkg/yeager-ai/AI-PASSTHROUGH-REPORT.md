# Yeager AI App Passthrough — Implementation & Verification Report

- **Date:** 2026-12-09 (UTC+7)
- **Author:** Lux (QA/Code Agent)
- **Branch:** `fix/ai-app-passthrough`
- **Authority:** `C:\projects\lux-ai-task\STEER-2215.md` (Owner Rulings 2026-12-09 22:12–22:15, superseding prior U1-blocked state in `f63ec77`)
- **Machine:** `Viktor-PC` (Windows 11 x64, Administrator session)

---

## 1. Executive Summary

Per `STEER-2215.md`, Owner Rulings 2026-12-09 22:12–22:15 superseded the earlier U1-blocked report (`f63ec77`, where no failure reproduced on `Viktor-PC`) and directed:
1. Follow the Bitdefender-exemption precedent (`BUILTIN_AV_UPDATE_DOMAINS`) to add AI application auth and API domains to a built-in always-on whitelist in Levi (`BUILTIN_AI_DOMAINS`), with no field case required.
2. Cover **Devin Desktop** as the key case, recognizing that it authenticates through the **Windsurf / Codeium** gate rather than Devin's own domain alone.

**Implemented & Verified:**
- **U2 (`crates/levi/src/lib.rs`):** Added `BUILTIN_AI_DOMAINS`, `PassThroughReason::AiApp`, `is_builtin_ai_app()`, and `is_builtin_bypass()` integration, using zero-allocation dot-boundary matching (`matches_host`), always-on evaluation (independent of `compat_mode`), and fail-open behavior on missing/invalid SNI (`PassThroughReason::NoSni`).
- **U3 (Unit Tests & Live Rig):**
  - `levi` unit tests: **67 passed; 0 failed; 0 ignored** (including positive matches across all 14 AI families, case insensitivity, negative lookalike/suffix-collision/broad-domain checks, flow-level `ClientHelloAction::SendRaw` + `HandshakeTracker` bypass proof, and list integrity checks).
  - `erwin` unit tests: **17 passed; 0 failed; 0 ignored**.
  - `hange` unit tests: **105 passed; 0 failed; 1 ignored** (`pool::tests::live_routes`).
  - Live `levi.exe --all --profile auto` rig:
    - **Run A (20 AI & Windsurf/Codeium hosts):** **20/20** HTTPS probes succeeded; Levi telemetry recorded `21` intercepted, **`0` stabilized (`0.0%`)** — confirming 100% raw passthrough.
    - **Run B (4 non-whitelisted hosts: `example.com`, `www.google.com`, `github.com`, `cloudflare.com`):** **4/4** HTTPS probes succeeded; Levi telemetry recorded `5` intercepted, **`4` stabilized (`80.0%`)** — confirming Yeager continues to stabilize non-whitelisted traffic.

---

## 2. Devin Desktop / Windsurf Gate Evidence (`Viktor-PC`)

Inspection of the installed Devin Desktop application on `Viktor-PC` confirms it runs on the Windsurf/Codeium shell and auth extension:
- **Executable & AppID:** `C:\soft\Devin\Devin.exe` (`Get-StartApps` reports `Name: Devin`, `AppID: Exafunction.Windsurf`).
- **Extension & Logs:** `C:\Users\Viktor\AppData\Roaming\Devin\logs\20261209T184247\window1\exthost\codeium.windsurf\Devin.log` and `C:\soft\Devin\resources\app\extensions\windsurf-auth\`.
- **Observed Auth / API Hosts in `C:\soft\Devin\resources\app\product.json`, `extensions\windsurf-auth\**\*.js`, and `extensions\windsurf\dist\**\*.js`:**
  - **Windsurf:** `windsurf.com`, `register.windsurf.com`, `cdn.windsurf.com`, `docs.windsurf.com`, `marketplace.windsurf.com`, `your-company.windsurf.com`, `windsurf.fedstart.com`
  - **Codeium:** `server.codeium.com`, `server-beta.codeium.com`, `server-staging.codeium.com`, `windsurf-stable.codeium.com`, `windsurf-stable.codeiumdata.com`, `inference.codeium.com`, `inference-us-west-lb.codeium.com`, `southcentral.codeium.com`, `southcentral-lb.codeium.com`, `unleash.codeium.com`
  - **Devin:** `app.devin.ai`, `app.beta.devin.ai`, `docs.devin.ai`, `beta.devinenterprise.com`, `staging.itsdev.in`
- **Live Reachability Notes:** Under `levi.exe --all --profile auto`, `windsurf.com` (`308`, `0.214s`), `register.windsurf.com` (`404`, `0.378s`), `server.codeium.com` (`404`, `0.153s`), `windsurf-stable.codeium.com` (`401`, `0.905s`), and `app.devin.ai` (`200`, `0.138s`) all completed TLS handshakes and passed through raw. (`inference.codeium.com` returned `curl: (6) Could not resolve host`, indicating an internal/non-public DNS name.)

---

## 3. U2 Design & Implementation (`crates/levi/src/lib.rs`)

Following the `BUILTIN_AV_UPDATE_DOMAINS` (`PassThroughReason::AvUpdate`) precedent:
1. **`BUILTIN_AI_DOMAINS`:** Covers auth and API apex/subdomain roots for all 14 required families:
   - **OpenAI / ChatGPT:** `openai.com`, `chatgpt.com`, `oaistatic.com`, `oaiusercontent.com`
   - **Anthropic / Claude:** `anthropic.com`, `claude.ai`, `claude.com`, `claudeusercontent.com`
   - **Google Gemini:** `gemini.google.com`, `aistudio.google.com`, `makersuite.google.com`, `generativelanguage.googleapis.com`, `aiplatform.googleapis.com`, `cloudcode-pa.googleapis.com`, `accounts.google.com`, `oauth2.googleapis.com` *(scoped to Gemini/AI/OAuth hosts so `google.com` / `www.google.com` remain stabilized)*
   - **Qwen:** `qwen.ai`, `qwenlm.ai`, `dashscope.aliyuncs.com`, `dashscope-intl.aliyuncs.com`
   - **DeepSeek:** `deepseek.com`
   - **xAI:** `x.ai`, `grok.com`
   - **Mistral:** `mistral.ai`
   - **GitHub Copilot:** `githubcopilot.com`, `copilot.github.com`, `copilot-proxy.githubusercontent.com`, `copilot-telemetry.githubusercontent.com` *(scoped to Copilot hosts so `github.com` remains stabilized)*
   - **Cursor:** `cursor.sh`, `cursor.com`, `cursorapi.com`
   - **Perplexity:** `perplexity.ai`, `pplx.ai`
   - **Poe:** `poe.com`
   - **Hugging Face:** `huggingface.co`, `hf.co`
   - **Devin:** `devin.ai`, `cognition.ai`, `devinenterprise.com`, `itsdev.in`
   - **Windsurf / Codeium:** `windsurf.com`, `codeium.com`, `codeiumdata.com`, `windsurf.fedstart.com`
2. **Matching & Semantics:**
   - `is_builtin_ai_app(domain)` evaluates `BUILTIN_AI_DOMAINS.iter().any(|target| matches_host(domain, target))`, enforcing case-insensitive exact or dot-boundary subdomain matching.
   - `evaluate_pass_through(sni, compat_mode, custom_excluded)` returns `Some(PassThroughReason::AiApp)` unconditionally (always-on, even when `compat_mode == false`).
   - Missing, empty, or invalid-FQDN SNIs continue to fail open via `Some(PassThroughReason::NoSni)`.
   - In the WinDivert packet loop, `PassThroughReason::AiApp` increments `STATS_COMPAT_UNTOUCHED` and `STATS_BYPASSED`, sends the packet via `ResilienceEngine::send_raw`, and skips `HandshakeTracker::record_client_hello` (no ClientHello split, no inbound RST silencing).

---

## 4. U3 Verification Evidence

### 4.1 Unit Tests (Post-Final-Edit)
- `cargo +1.99.1-x86_64-pc-windows-msvc test -p levi --lib`: **67 passed; 0 failed; 0 ignored**.
  - `tests::test_ai_app_matcher_cases`: verifies all 14 AI families (with `compat_mode` `false` and `true`), case insensitivity, fail-open `None`/`""` SNI, helper invariants, and negative lookalike/suffix/non-AI cases (`evil-openai.com`, `mychatgpt.com`, `openai.com.evil.com`, `claude.org`, `evil-windsurf.com`, `mycodeium.com`, `codeium.com.attacker.net`, `windsurf.org`, `devin.com`, `fake-deepseek.com`, `not-cursor.sh`, `fake-huggingface.co`, `google.com`, `www.google.com`, `github.com`, `gist.github.com`, `example.com`).
  - `tests::test_ai_app_flow_decision_bypasses_split_and_rst_drop`: verifies `register.windsurf.com`, `server.codeium.com`, and `app.devin.ai` return `ClientHelloAction::SendRaw` with no `HandshakeTracker` registration, while `example.com` returns `ClientHelloAction::Enqueued` and registers in `HandshakeTracker`.
  - `tests::test_builtin_ai_domains_list_integrity`: verifies non-empty, trimmed, lowercase, valid FQDN, and duplicate-free entries.
- `cargo +1.99.1-x86_64-pc-windows-msvc test -p erwin --lib`: **17 passed; 0 failed; 0 ignored**.
- `cargo +1.99.1-x86_64-pc-windows-msvc test -p hange --lib`: **105 passed; 0 failed; 1 ignored**.

### 4.2 Live Rig Verification (`target\debug\levi.exe --all --profile auto`)

#### Run A — AI & Windsurf/Codeium Passthrough (20 Hosts)
- **Curl Results (20/20 OK):**
  - `windsurf.com` (`308`, `0.214s`), `register.windsurf.com` (`404`, `0.378s`), `server.codeium.com` (`404`, `0.153s`), `windsurf-stable.codeium.com` (`401`, `0.905s`), `app.devin.ai` (`200`, `0.138s`)
  - `claude.ai` (`403`, `0.155s`), `api.anthropic.com` (`404`, `0.365s`), `auth.openai.com` (`200`, `0.686s`), `chatgpt.com` (`200`, `0.264s`), `accounts.google.com` (`302`, `0.224s`), `generativelanguage.googleapis.com` (`404`, `0.198s`), `chat.qwen.ai` (`405`, `0.156s`), `api.deepseek.com` (`401`, `0.273s`), `api.x.ai` (`421`, `0.429s`), `api.mistral.ai` (`404`, `0.395s`), `api.githubcopilot.com` (`404`, `0.989s`), `api2.cursor.sh` (`200`, `0.774s`), `www.perplexity.ai` (`403`, `0.197s`), `poe.com` (`403`, `0.386s`), `huggingface.co` (`200`, `0.175s`)
- **Levi Telemetry:**
  - `Total TLS Handshakes Intercepted : 21`
  - `Sessions Stabilized (Multi-Split): 0`
  - `Inbound Middlebox RSTs Silenced  : 0`
  - `Stabilization Coverage Rate      : 0.0%`

#### Run B — Non-Whitelisted Traffic (4 Hosts)
- **Curl Results (4/4 OK):**
  - `example.com` (`200`, `0.138s`), `www.google.com` (`200`, `0.206s`), `github.com` (`200`, `0.131s`), `cloudflare.com` (`301`, `0.203s`)
- **Levi Telemetry:**
  - `Total TLS Handshakes Intercepted : 5`
  - `Sessions Stabilized (Multi-Split): 4`
  - `Inbound Middlebox RSTs Silenced  : 0`
  - `Stabilization Coverage Rate      : 80.0%`

---

## 5. Prior Baseline Note
The prior U1 non-reproduction investigation on `Viktor-PC` (before Owner Rulings 2026-12-09 22:12–22:15 superseded the U1-blocked state) is recorded in git commit `f63ec77`.
