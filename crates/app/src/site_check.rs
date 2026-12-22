//! "This site won't open": turns what [`erwin::site`] and the blocklist find
//! into one sentence and, where Yeager can help, one button.

use common::lang::tr;
use common::{Config, DohProvider, Scope, TransportProfile, t};
use erwin::site::Outcome;

/// What the button under the result does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fix {
    /// Never block this site.
    Unblock,
    /// Open the DNS page to pick another server.
    OpenDns,
    TurnOn,
    /// Add the site to the picked domains.
    PickSite,
    /// Switch the engine to Hardened.
    Harden,
    /// Let the site go around the engine.
    SkipSite,
}

impl Fix {
    pub fn label(self) -> &'static str {
        match self {
            Fix::Unblock => tr("Bỏ chặn trang này", "Unblock this site"),
            Fix::OpenDns => tr("Mở trang DNS", "Open DNS"),
            Fix::TurnOn => tr("Bật Yeager", "Turn Yeager on"),
            Fix::PickSite => tr("Thêm vào tên miền đã chọn", "Add to picked domains"),
            Fix::Harden => tr("Dùng chế độ Tăng cường", "Use Hardened mode"),
            Fix::SkipSite => tr("Cho trang này đi thẳng", "Let this site go straight through"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The site can be reached from this PC.
    pub ok: bool,
    pub title: String,
    pub text: String,
    pub fix: Option<Fix>,
}

/// What Yeager is doing for the site, as far as the advice depends on it.
#[derive(Debug, Clone, Copy)]
pub struct State {
    pub engine_on: bool,
    /// In the skipped domains.
    pub skipped: bool,
    /// The engine only handles picked domains and this is not one.
    pub unpicked: bool,
    pub hardened: bool,
    /// What the DNS provider filters by itself, if anything.
    pub provider_filters: bool,
}

/// `domain` or one above it is in `list`.
fn listed(list: &[String], domain: &str) -> bool {
    list.iter().any(|d| domain == d || domain.strip_suffix(d.as_str()).is_some_and(|rest| rest.ends_with('.')))
}

impl State {
    pub fn of(cfg: &Config, engine_on: bool, domain: &str) -> Self {
        Self {
            engine_on,
            skipped: listed(&cfg.custom_excluded_domains, domain),
            unpicked: cfg.scope == Scope::HostList && !listed(&cfg.selected_hosts, domain),
            hardened: cfg.transport_profile == TransportProfile::Hardened,
            provider_filters: cfg.doh_enabled
                && !cfg.doh_auto
                // The user's own server usually filters: that is why one picks it.
                && (cfg.doh_provider == DohProvider::Custom || cfg.doh_provider.filters().is_some()),
        }
    }
}

/// `blocked`: Yeager's own ad blocking stops the site.
pub fn report(domain: &str, blocked: bool, outcome: Outcome, s: State) -> Report {
    let bad = |title: &str, text: String, fix| Report { ok: false, title: title.to_string(), text, fix };
    if blocked {
        return bad(
            tr("Chặn quảng cáo đang chặn trang này", "Ad blocking is blocking this site"),
            t!("{domain} hoặc máy chủ đứng sau nó nằm trong danh sách chặn.", "{domain}, or a server behind it, is on the blocklist."),
            Some(Fix::Unblock),
        );
    }
    match outcome {
        Outcome::Nulled if s.provider_filters => bad(
            tr("Máy chủ DNS đang chặn trang này", "The DNS server is blocking this site"),
            tr("Máy chủ DNS bạn chọn có bộ lọc riêng. Chọn máy chủ khác nếu bạn tin trang này.", "The DNS server you picked has its own filter. Pick another one if you trust this site.").into(),
            Some(Fix::OpenDns),
        ),
        Outcome::Nulled | Outcome::NoAddress => bad(
            tr("Không tìm thấy địa chỉ của trang", "The site's address was not found"),
            tr("Kiểm tra xem tên có đúng không. Nếu đúng, thử máy chủ DNS khác.", "Check the name for typos. If it is right, try another DNS server.").into(),
            Some(Fix::OpenDns),
        ),
        Outcome::NoConnection => bad(
            tr("Máy chủ của trang không trả lời", "The site's server does not answer"),
            tr("Trang có thể đang hỏng, hoặc nhà mạng chặn địa chỉ của nó. Yeager không sửa được trường hợp này.", "The site may be down, or your ISP blocks its address. Yeager cannot fix this one.").into(),
            None,
        ),
        Outcome::BadCertificate => bad(
            tr("Chứng chỉ của trang không hợp lệ", "The site's certificate is not valid"),
            tr("Trang cấu hình sai, hoặc có ai đó đang chen vào kết nối. Đừng nhập mật khẩu ở trang này.", "The site is set up wrong, or something is sitting in the connection. Do not type passwords there.").into(),
            None,
        ),
        Outcome::Cut => {
            let fix = if !s.engine_on {
                Some(Fix::TurnOn)
            } else if s.skipped {
                None
            } else if s.unpicked {
                Some(Fix::PickSite)
            } else if !s.hardened {
                Some(Fix::Harden)
            } else {
                Some(Fix::SkipSite)
            };
            bad(
                tr("Kết nối bị cắt giữa chừng", "The connection is cut halfway"),
                if s.engine_on && s.skipped {
                    tr("Trang này đang nằm trong Tên miền bỏ qua. Bỏ nó khỏi danh sách ở trang Engine rồi thử lại.", "This site is in Skipped domains. Take it off the list on the Engine page and try again.")
                } else {
                    tr("Đây thường là dấu hiệu nhà mạng can thiệp vào trang này.", "This is usually a sign that the network interferes with this site.")
                }
                .into(),
                fix,
            )
        }
        Outcome::Answered(code @ 500..) => bad(
            tr("Trang đang gặp lỗi", "The site has a problem"),
            t!("Máy chủ của trang báo lỗi {code}. Lỗi nằm ở phía trang web, thử lại sau.", "The site's server reports error {code}. The fault is on their side, try again later."),
            None,
        ),
        Outcome::Answered(_) => Report {
            ok: true,
            title: tr("Máy này kết nối được tới trang", "This PC can reach the site").into(),
            text: tr("Nếu trang vẫn lỗi hoặc thiếu nội dung, xem mục Vừa bị chặn ở trang Chặn quảng cáo, hoặc thử tắt tiện ích của trình duyệt.", "If the page is still broken, look at Recently blocked on the Ad blocking page, or turn off browser extensions.").into(),
            fix: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ON: State = State { engine_on: true, skipped: false, unpicked: false, hardened: false, provider_filters: false };

    #[test]
    fn a_cut_suggests_the_next_step_not_yet_taken() {
        let fix = |s| report("a.example", false, Outcome::Cut, s).fix;
        assert_eq!(fix(State { engine_on: false, ..ON }), Some(Fix::TurnOn));
        assert_eq!(fix(State { unpicked: true, ..ON }), Some(Fix::PickSite));
        assert_eq!(fix(ON), Some(Fix::Harden));
        assert_eq!(fix(State { hardened: true, ..ON }), Some(Fix::SkipSite));
        assert_eq!(fix(State { skipped: true, ..ON }), None);
    }

    #[test]
    fn blocking_is_named_before_anything_else() {
        assert_eq!(report("a.example", true, Outcome::Nulled, ON).fix, Some(Fix::Unblock));
        assert_eq!(report("a.example", false, Outcome::Nulled, ON).fix, Some(Fix::OpenDns));
        assert!(report("a.example", false, Outcome::Answered(200), ON).ok);
        assert!(!report("a.example", false, Outcome::Answered(502), ON).ok);
    }

    #[test]
    fn lists_cover_subdomains_only() {
        let list = ["example.com".to_string()];
        assert!(listed(&list, "example.com") && listed(&list, "www.example.com"));
        assert!(!listed(&list, "badexample.com"));
    }
}
