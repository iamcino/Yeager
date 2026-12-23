# Ad blocking and DNS providers: UI contract

**English** · [Tiếng Việt](#tiếng-việt)

The DNS engine (`crates/hange`) and the app (`crates/app/src/blocklist.rs`)
already implement ad and tracker blocking with the
[HaGeZi DNS blocklists](https://github.com/hagezi/dns-blocklists) and six DoH
providers. This page lists the names `crates/app/ui/app.slint` exposes and how
`main.rs` binds them.

## 1. DNS provider rows

`DohProvider::ALL` now has six entries, and `set-doh-provider(int)` indexes it
in this order (`-1` stays Auto):

| Index | Provider | Server name | Filters |
|------:|----------|-------------|---------|
| 0 | Cloudflare | `cloudflare-dns.com` | none |
| 1 | Google | `dns.google` | none |
| 2 | AdGuard | `dns.adguard-dns.com` | ads and trackers |
| 3 | Quad9 | `dns.quad9.net` | malicious domains |
| 4 | Control D | `freedns.controld.com` | none |
| 5 | OpenDNS | `doh.opendns.com` | none |

- Add rows for indexes 3, 4 and 5, with `badge: root.dns-stats[3..5]` and the
  same `selected` / `clicked` pattern as rows 0 to 2. Mullvad's public DNS
  closed on 2 November 2026, so index 4 is Control D, not Mullvad.
- If the UI uses `dns-provider-count`, Rust sets it with
  `ui.set_dns_provider_count(DohProvider::ALL.len() as i32)` (6).
- Change the default of `dns-stats` to six entries:
  `["—", "—", "—", "—", "—", "—"]`. Rust already sends six.
- Change the default of `dns-ecs` to `false`. ECS is now off by default and only
  ever sent to Google; the toggle can say so ("Google only").
- Filter notes for rows: `DohProvider::filters()` gives the Vietnamese and
  English text, or `None`.

## 2. Ad blocking

### Properties

| Name | Type | Meaning |
|------|------|---------|
| `blocklist-enabled` | `in-out bool` | Blocking on or off (default off). |
| `blocklist-index` | `in-out int` | Selected list, 0 to 7 (default 3, Pro). |
| `blocklist-options` | `in [string]` | List names in the current language, 8 entries. |
| `dns-local` | `in bool` | The local DNS is running. Blocking happens inside it, so the page says "not blocking" without it. |
| `allowed-domains` | `in [string]` | The domains in `allow.txt`, edited in domain sheet 3. |
| `blocklist-tif` | `in-out bool` | Add the Threat Intelligence Feeds list (mini). |
| `blocklist-status` | `in string` | One line: entries, list version, last update, or the last error. |
| `blocklist-busy` | `in bool` | A download is running (show a spinner, disable "Update now"). |
| `blocklist-blocked` | `in string` | "N blocked today · M since start", already formatted. |

### Callbacks

| Name | When |
|------|------|
| `blocklist-toggled(bool)` | The user turns blocking on or off. |
| `blocklist-selected(int)` | The user picks a list. |
| `blocklist-tif-toggled(bool)` | The user turns the threat feed on or off. |
| `blocklist-update-now()` | The user presses "Update now". |
| `blocklist-edit-allow()` | The user opens the "Unblocked domains" sheet: Rust reads `allow.txt` into `allowed-domains`. |

### Lists (`blocklist-options` order)

0 Light, 1 Normal, 2 Pro mini, 3 Pro, 4 Pro++ mini, 5 Pro++, 6 Ultimate mini,
7 Ultimate. In Vietnamese the first ones read Nhẹ, Cân bằng and "… rút gọn".
The names are bare; the UI's own `blocklist-notes` describe each level.

### Rust binding

`main.rs` binds them like this (`cfg` is the shared `Rc<RefCell<Config>>`,
`w` the weak window); the status refresh runs every 2 s while the ad
blocking page shows:

```rust
ui.set_blocklist_enabled(cfg.borrow().blocklist_enabled);
ui.set_blocklist_tif(cfg.borrow().blocklist_tif);
ui.set_blocklist_index(blocklist::index(&cfg.borrow()));
ui.set_blocklist_options(slint::ModelRc::new(slint::VecModel::from(
    blocklist::options().into_iter().map(Into::into).collect::<Vec<slint::SharedString>>(),
)));

ui.on_blocklist_toggled({
    let cfg = cfg.clone();
    move |on| {
        let mut c = cfg.borrow_mut();
        c.blocklist_enabled = on;
        config::save(&c);
        blocklist::apply(&c);
    }
});
ui.on_blocklist_selected({
    let cfg = cfg.clone();
    move |i| {
        let mut c = cfg.borrow_mut();
        if blocklist::select(&mut c, i) {
            config::save(&c);
            blocklist::apply(&c);
        }
    }
});
ui.on_blocklist_tif_toggled({
    let cfg = cfg.clone();
    move |on| {
        let mut c = cfg.borrow_mut();
        c.blocklist_tif = on;
        config::save(&c);
        blocklist::apply(&c);
    }
});
ui.on_blocklist_update_now(|| hange::blocklist::update_now());
ui.on_blocklist_edit_allow(/* set_allowed_domains(&ui) */);

// Refresh the status about once a second while the DNS page shows.
let s = hange::blocklist::status();
ui.set_blocklist_busy(s.busy);
ui.set_blocklist_status(blocklist::status_text(&s, blocklist::age(&s)).into());
ui.set_blocklist_blocked(blocklist::blocked_text(&s).into());
```

When the language changes, `blocklist-options` and the status line are set
again.

### Behaviour the UI can rely on

- Turning blocking on starts the first download at once; the status shows
  "busy" until it ends. Later updates run in the background every 24 hours.
- If a download fails, the lists already on disk stay in use and the error
  appears in `blocklist-status`. A list on disk that will not load is left
  out, the other list keeps blocking, and the broken one is downloaded again
  at once.
- Blocked names get `0.0.0.0` / `::`, so pages fail fast instead of timing out.
- Update and DoH hosts are never blocked, so the app can always update itself.

---

## Tiếng Việt

Engine DNS và app đã làm xong phần chặn quảng cáo bằng danh sách HaGeZi và sáu
nhà cung cấp DoH. Trang này liệt kê các tên `crates/app/ui/app.slint` cung cấp
và cách `main.rs` nối vào; các tên ở phần tiếng Anh là tên chính xác.

- **Nhà cung cấp DNS:** thêm hàng cho chỉ số 3 (Quad9), 4 (Control D),
  5 (OpenDNS), dùng `dns-stats[3..5]`; đổi mặc định `dns-stats` thành 6 phần tử
  và `dns-ecs` thành `false` (ECS nay mặc định tắt và chỉ gửi cho Google).
- **Chặn quảng cáo:** bảy thuộc tính `blocklist-*` và năm callback ở trên. Danh
  sách gồm 8 mức, mặc định Pro (chỉ số 3). Tính năng mặc định tắt.
- **Hành vi:** bật lên là tải ngay, sau đó tự cập nhật mỗi 24 giờ; tải lỗi thì
  giữ danh sách cũ và hiện lỗi ở dòng trạng thái; tên miền bị chặn trả về
  `0.0.0.0` / `::`; máy chủ cập nhật và DoH không bao giờ bị chặn.
