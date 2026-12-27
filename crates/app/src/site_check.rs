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
    /// Leave Observe, where the engine changes nothing.
    UseAuto,
}

impl Fix {
    pub fn label(self) -> &'static str {
        match self {
            Fix::Unblock => tr("Bỏ chặn trang này", "Unblock this site"),
            Fix::OpenDns => tr("Mở trang DNS", "Open DNS"),
            Fix::TurnOn => tr("Bật Yeager", "Turn Yeager on"),
            Fix::PickSite => tr("Thêm vào tên miền đã chọn", "Add to picked domains"),
            Fix::UseAuto => tr("Dùng chế độ Tự động", "Use Auto mode"),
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
    /// The engine only watches.
    pub observing: bool,
    /// What the DNS provider filters by itself, if anything.
    pub provider_filters: bool,
}

/// `domain` or one above it is in `list`.
fn listed(list: &[String], domain: &str) -> bool {
    list.iter().any(|d| domain == d || domain.strip_suffix(d.as_str()).is_some_and(|rest| rest.ends_with('.')))
}

/// What came of a try over HTTP/3, which runs past the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Http3 {
    /// The site does not offer it, or it could not be tried.
    Unknown,
    Open,
    /// The site offers it and nothing came back.
    Dropped,
}

impl Http3 {
    /// `None` when there was nothing to try it for.
    pub fn of(reached: Option<bool>) -> Self {
        match reached {
            None => Http3::Unknown,
            Some(true) => Http3::Open,
            Some(false) => Http3::Dropped,
        }
    }
}

impl State {
    /// The engine handles this site, so another way may help after a cut.
    pub fn can_try_ways(self) -> bool {
        self.engine_on && !self.skipped && !self.unpicked && !self.observing
    }

    pub fn of(cfg: &Config, engine_on: bool, domain: &str) -> Self {
        Self {
            engine_on,
            skipped: listed(&cfg.custom_excluded_domains, domain),
            unpicked: cfg.scope == Scope::HostList && !listed(&cfg.selected_hosts, domain),
            observing: cfg.transport_profile == TransportProfile::Observe,
            provider_filters: cfg.doh_enabled
                && !cfg.doh_auto
                // The user's own server usually filters: that is why one picks it.
                && (cfg.doh_provider == DohProvider::Custom || cfg.doh_provider.filters().is_some()),
        }
    }
}

/// A way for the engine to handle one site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// As it is set now: the first cut may have been chance.
    Now,
    Fast,
    Hardened,
    /// Around the engine.
    Straight,
}

impl Way {
    /// The profile that gives a site this way. For one site, Observe means
    /// straight through.
    pub fn profile(self) -> Option<TransportProfile> {
        match self {
            Way::Now => None,
            Way::Fast => Some(TransportProfile::Fast),
            Way::Hardened => Some(TransportProfile::Hardened),
            Way::Straight => Some(TransportProfile::Observe),
        }
    }
}

/// After a cut: tries each way until the site answers. `check` opens the site
/// with the profile it is given.
pub fn find_way(mut check: impl FnMut(Option<TransportProfile>) -> Outcome) -> Option<(Way, Outcome)> {
    [Way::Now, Way::Fast, Way::Hardened, Way::Straight].into_iter().find_map(|way| {
        let outcome = check(way.profile());
        matches!(outcome, Outcome::Answered(_)).then_some((way, outcome))
    })
}

/// The site answered once it was handled `way`.
pub fn found(domain: &str, way: Way) -> Report {
    let text = match way {
        Way::Now => tr("Lần đầu kết nối bị cắt, lần sau thì được. Nếu trang hay bị như vậy, bấm Kiểm tra lại khi nó đang lỗi.", "The first try was cut, the next one worked. If this happens often, press Check again while the site is failing.").into(),
        Way::Fast => t!("{domain} chạy được với chế độ Nhanh. Yeager đã nhớ, chỉ cho trang này. Tải lại trang để vào.", "{domain} works in Fast mode. Yeager remembers this for this site only. Reload the page."),
        Way::Hardened => t!("{domain} chạy được với chế độ Tăng cường. Yeager đã nhớ, chỉ cho trang này. Tải lại trang để vào.", "{domain} works in Hardened mode. Yeager remembers this for this site only. Reload the page."),
        Way::Straight => t!("{domain} chỉ vào được khi không qua engine. Yeager đã thêm vào Tên miền bỏ qua. Tải lại trang để vào.", "{domain} only opens without the engine. Yeager added it to Skipped domains. Reload the page."),
    };
    let title = if way == Way::Now {
        tr("Máy này kết nối được tới trang", "This PC can reach the site")
    } else {
        tr("Đã tìm được cách vào trang", "Found a way to open the site")
    };
    Report { ok: true, title: title.into(), text, fix: None }
}

/// `blocked`: Yeager's own ad blocking stops the site.
pub fn report(domain: &str, blocked: bool, outcome: Outcome, http3: Http3, s: State) -> Report {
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
        // The engine has no say here, so the usual advice still follows below
        // where it could help.
        Outcome::Cut if http3 == Http3::Open && s.can_try_ways() => bad(
            tr("Trang chỉ thông qua HTTP/3", "Only HTTP/3 gets through to the site"),
            tr("Đường thường bị cắt dù Yeager đã thử mọi cách, còn HTTP/3 thì thông. Trình duyệt bật HTTP/3 có thể vẫn mở được trang.", "The usual way is cut whatever Yeager tries, but HTTP/3 is open. A browser with HTTP/3 on may still open the site.").into(),
            None,
        ),
        Outcome::Cut => {
            let fix = if !s.engine_on {
                Some(Fix::TurnOn)
            } else if s.skipped {
                None
            } else if s.unpicked {
                Some(Fix::PickSite)
            } else if s.observing {
                Some(Fix::UseAuto)
            } else {
                None
            };
            bad(
                tr("Kết nối bị cắt giữa chừng", "The connection is cut halfway"),
                if s.engine_on && s.skipped {
                    tr("Trang này đang nằm trong Tên miền bỏ qua. Bỏ nó khỏi danh sách ở trang Engine rồi thử lại.", "This site is in Skipped domains. Take it off the list on the Engine page and try again.")
                } else if s.can_try_ways() {
                    tr("Yeager đã thử mọi cách xử lý mà kết nối vẫn bị cắt. Trang có thể đang hỏng, hoặc nhà mạng chặn theo cách Yeager không sửa được.", "Yeager tried every way it has and the connection is still cut. The site may be down, or your ISP blocks it in a way Yeager cannot fix.")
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
        Outcome::Answered(_) if http3 == Http3::Dropped => Report {
            ok: true,
            title: tr("Trang vào được, nhưng HTTP/3 bị chặn", "The site can be reached, but HTTP/3 is dropped").into(),
            text: tr("Mạng này hoặc một tường lửa chặn HTTP/3. Trình duyệt thử nó trước, nên trang có thể mở chậm hoặc lúc được lúc không. Nếu bị vậy, tắt “Experimental QUIC protocol” trong chrome://flags hoặc edge://flags.", "This network or a firewall drops HTTP/3. Browsers try it first, so the site may open slowly or only sometimes. If it does, turn off “Experimental QUIC protocol” in chrome://flags or edge://flags.").into(),
            fix: None,
        },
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

    const ON: State = State { engine_on: true, skipped: false, unpicked: false, observing: false, provider_filters: false };

    #[test]
    fn a_cut_suggests_the_next_step_not_yet_taken() {
        let fix = |s| report("a.example", false, Outcome::Cut, Http3::Unknown, s).fix;
        assert_eq!(fix(State { engine_on: false, ..ON }), Some(Fix::TurnOn));
        assert_eq!(fix(State { unpicked: true, ..ON }), Some(Fix::PickSite));
        assert_eq!(fix(State { observing: true, ..ON }), Some(Fix::UseAuto));
        // Every way has been tried by then.
        assert_eq!(fix(ON), None);
        assert_eq!(fix(State { skipped: true, ..ON }), None);
    }

    #[test]
    fn the_first_way_that_answers_is_kept() {
        let works_with = |good: Option<TransportProfile>| {
            find_way(|p| if p == good { Outcome::Answered(200) } else { Outcome::Cut }).map(|(way, _)| way)
        };
        assert_eq!(works_with(None), Some(Way::Now));
        assert_eq!(works_with(Some(TransportProfile::Fast)), Some(Way::Fast));
        assert_eq!(works_with(Some(TransportProfile::Hardened)), Some(Way::Hardened));
        assert_eq!(works_with(Some(TransportProfile::Observe)), Some(Way::Straight));
        assert_eq!(find_way(|_| Outcome::Cut), None);
        assert_eq!(find_way(|p| if p.is_none() { Outcome::NoConnection } else { Outcome::Answered(403) }).map(|w| w.0), Some(Way::Fast));
    }

    #[test]
    fn blocking_is_named_before_anything_else() {
        assert_eq!(report("a.example", true, Outcome::Nulled, Http3::Unknown, ON).fix, Some(Fix::Unblock));
        assert_eq!(report("a.example", false, Outcome::Nulled, Http3::Unknown, ON).fix, Some(Fix::OpenDns));
        assert!(report("a.example", false, Outcome::Answered(200), Http3::Unknown, ON).ok);
        assert!(!report("a.example", false, Outcome::Answered(502), Http3::Unknown, ON).ok);
    }

    #[test]
    fn http3_is_named_only_when_it_tells_something() {
        let of = |outcome, http3| report("a.example", false, outcome, http3, ON);
        let plain = of(Outcome::Answered(200), Http3::Unknown);
        assert_eq!(of(Outcome::Answered(200), Http3::Open).title, plain.title);
        let dropped = of(Outcome::Answered(200), Http3::Dropped);
        assert!(dropped.ok && dropped.title != plain.title);
        assert_ne!(of(Outcome::Cut, Http3::Open).title, of(Outcome::Cut, Http3::Unknown).title);
        assert_eq!(of(Outcome::Cut, Http3::Dropped).title, of(Outcome::Cut, Http3::Unknown).title);
    }

    #[test]
    fn lists_cover_subdomains_only() {
        let list = ["example.com".to_string()];
        assert!(listed(&list, "example.com") && listed(&list, "www.example.com"));
        assert!(!listed(&list, "badexample.com"));
    }
}
