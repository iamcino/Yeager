//! The look: which of Cino UI's materials the window is made of, when that of
//! a season is on offer, and the wing as the tray and the taskbar need it.

use crate::{AppearanceEvents, Art, MainWindow, Material, Theme};
use common::Config;
use erwin::config;
use slint::{ComponentHandle, Global, Model};
use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

/// Material numbers of the seasons; 0 to 3 are porcelain, glass, paper and ink.
pub const CHRISTMAS: i32 = 4;
pub const TET: i32 = 5;
/// Coal banked under ash; it belongs to no season.
pub const CINDER: i32 = 6;
/// The plain look. No material and no season: whoever picks it keeps it.
pub const CLASSIC: i32 = 7;
/// The number of the glass, the only one Windows' blur shows through.
pub const GLASS: i32 = 1;

/// Tết 2027 came early, with version 1.12.0, and took the rest of Christmas.
/// It stays to the end of the kit's own season.
const EARLY_TET: std::ops::RangeInclusive<(u16, u16, u16)> = (2026, 12, 1)..=(2027, 2, 13);

/// The season on offer on a day, by this PC's date: its material, or 0.
fn season((year, month, day): (u16, u16, u16)) -> i32 {
    if EARLY_TET.contains(&(year, month, day)) {
        return TET;
    }
    match cino_ui::season::on(year.into(), month.into(), day.into()) {
        Some(cino_ui::material::Kind::Christmas) => CHRISTMAS,
        Some(cino_ui::material::Kind::Tet) => TET,
        _ => 0,
    }
}

/// Whether a material is there all year.
fn lasting(kind: i32) -> bool {
    (0..CHRISTMAS).contains(&kind) || kind == CINDER || kind == CLASSIC
}

/// The material to show. Out of season the one chosen before comes back.
fn kind(cfg: &Config, season: i32) -> i32 {
    if cfg.material.map(i32::from) == Some(CLASSIC) {
        return CLASSIC;
    }
    let wanted = (season == CHRISTMAS && cfg.festive) || (season == TET && cfg.tet);
    if wanted { season } else { cfg.material.map(i32::from).filter(|m| lasting(*m)).unwrap_or(0) }
}

/// The material for these settings and the season on offer today, or 0.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn worn(cfg: &Config) -> (i32, i32) {
    let season = season(today());
    (kind(cfg, season), season)
}

/// Records a pick from the Appearance page. It says nothing about the other
/// season, and one made out of season nothing about either.
pub fn pick(cfg: &mut Config, picked: i32, season: i32) {
    if picked == CLASSIC {
        // It outlasts every season, so it answers for none of them.
        cfg.material = Some(CLASSIC as u8);
        return;
    }
    if cfg.material == Some(CLASSIC as u8) {
        cfg.material = Some(0);
    }
    match season {
        CHRISTMAS => cfg.festive = picked == CHRISTMAS,
        TET => cfg.tet = picked == TET,
        _ => {}
    }
    if lasting(picked) {
        cfg.material = Some(picked as u8);
    }
}

/// The accent of Classic until one is picked, an index of the kit's accents.
const AQUA: i32 = 5;

/// The accent of Classic as an index of the kit's accents, where 0 is blue.
/// A saved 0 is no pick, so blue is saved as the number after the last.
pub fn accent(cfg: &Config) -> i32 {
    match i32::from(cfg.classic_accent) {
        picked @ 1..=AQUA => picked,
        6 => 0,
        _ => AQUA,
    }
}

fn pick_accent(cfg: &mut Config, picked: i32) {
    cfg.classic_accent = if picked == 0 { 6 } else { picked.clamp(1, AQUA) as u8 };
}

#[cfg(windows)]
pub fn today() -> (u16, u16, u16) {
    // SAFETY: fills in a plain struct.
    let now = unsafe {
        let mut now = std::mem::zeroed();
        windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut now);
        now
    };
    (now.wYear, now.wMonth, now.wDay)
}

#[cfg(not(windows))]
pub fn today() -> (u16, u16, u16) {
    (2026, 7, 1)
}

fn apply(ui: &MainWindow, cfg: &Config) {
    let season = season(today());
    let (material, kind) = (Material::get(ui), kind(cfg, season));
    ui.set_season(season);
    if season != 0 {
        material.set_season(season);
    }
    let flame = i32::from(cfg.flame.min(4));
    if material.get_flame() != flame {
        material.set_flame(flame);
        burn(&Art::get(ui), flame as usize);
        if kind == CINDER {
            ui.invoke_backdrop_changed();
        }
    }
    let theme = Theme::get(ui);
    ui.set_classic_accent(accent(cfg));
    let was = (theme.get_classic(), material.get_kind());
    wear(&theme, &material, kind);
    if was != (theme.get_classic(), material.get_kind()) {
        ui.invoke_backdrop_changed();
    }
}

/// Puts a look on a window: a material, or Classic in place of them all.
pub fn wear(theme: &Theme, material: &Material, kind: i32) {
    if kind != CLASSIC && material.get_kind() != kind {
        material.set_kind(kind);
    }
    if theme.get_classic() != (kind == CLASSIC) {
        theme.set_classic(kind == CLASSIC);
    }
}

/// Dresses the window in the saved material and keeps it so. Call once, after
/// `bootstrap!`, which has loaded the choices of earlier versions by then.
pub fn bind(ui: &MainWindow, cfg: &Rc<RefCell<Config>>) {
    cino_ui::bind_materials!(Material::get(ui));
    let theme = Theme::get(ui);
    {
        let mut cfg = cfg.borrow_mut();
        if cfg.material.is_none() {
            // The first start of the new look. Who had Liquid Glass gets
            // glass, and the wide window of before is not kept.
            cfg.material = Some(if AppearanceEvents::get(ui).get_material() == GLASS { GLASS as u8 } else { 0 });
            cfg.window_size = None;
            config::save(&cfg);
        }
    }
    // The material decides these now; only light or dark is left to choose.
    theme.set_frosted(false);
    AppearanceEvents::get(ui).set_auto_accent(false);

    apply(ui, &cfg.borrow());
    {
        let (w, cfg) = (ui.as_weak(), cfg.clone());
        ui.on_pick_material(move |picked| {
            let Some(ui) = w.upgrade() else { return };
            pick(&mut cfg.borrow_mut(), picked, ui.get_season());
            config::save(&cfg.borrow());
            apply(&ui, &cfg.borrow());
        });
    }
    {
        let (w, cfg) = (ui.as_weak(), cfg.clone());
        ui.on_pick_flame(move |flame| {
            let Some(ui) = w.upgrade() else { return };
            cfg.borrow_mut().flame = flame.clamp(0, 4) as u8;
            config::save(&cfg.borrow());
            apply(&ui, &cfg.borrow());
        });
    }
    {
        let (w, cfg) = (ui.as_weak(), cfg.clone());
        ui.on_pick_classic_accent(move |accent| {
            let Some(ui) = w.upgrade() else { return };
            pick_accent(&mut cfg.borrow_mut(), accent);
            config::save(&cfg.borrow());
            apply(&ui, &cfg.borrow());
        });
    }
    // Yeager runs for weeks: notice the season come and go.
    let (w, cfg) = (ui.as_weak(), cfg.clone());
    let timer = Box::leak(Box::new(slint::Timer::default()));
    timer.start(slint::TimerMode::Repeated, Duration::from_secs(3600), move || {
        if let Some(ui) = w.upgrade() {
            apply(&ui, &cfg.borrow());
        }
    });
}

/// What the flames look like from the coolest to the hottest part of a coal,
/// in the order of `Material.flame` (Cino UI's themes/cinder/theme.json).
const HEAT: [[[u8; 3]; 3]; 5] = [
    [[0xb8, 0x38, 0x0a], [0xf0, 0x80, 0x2a], [0xff, 0xd8, 0xa0]],
    [[0xa8, 0x14, 0x1a], [0xef, 0x60, 0x52], [0xff, 0xcb, 0xbb]],
    [[0x0d, 0x70, 0x48], [0x35, 0xb8, 0x80], [0xc8, 0xf5, 0xda]],
    [[0x1c, 0x48, 0xb8], [0x64, 0x9d, 0xf6], [0xd6, 0xe7, 0xff]],
    [[0x6a, 0x35, 0xa8], [0xb5, 0x90, 0xec], [0xee, 0xdf, 0xff]],
];

/// The colour as hot as `c`, a colour of the orange fire, in another flame.
fn aflame(c: [u8; 3], flame: usize) -> [u8; 3] {
    let bright = |c: [u8; 3]| 0.3 * f32::from(c[0]) + 0.59 * f32::from(c[1]) + 0.11 * f32::from(c[2]);
    let (from, to, at) = (HEAT[0].map(bright), HEAT[flame], bright(c));
    let (i, k) = if at < from[0] {
        return to[0].map(|v| (f32::from(v) * at / from[0]) as u8);
    } else if at < from[1] {
        (0, (at - from[0]) / (from[1] - from[0]))
    } else {
        (1, ((at - from[1]) / (from[2] - from[1])).min(1.0))
    };
    std::array::from_fn(|n| (f32::from(to[i][n]) * (1.0 - k) + f32::from(to[i + 1][n]) * k) as u8)
}

/// Lights the wing of coal in a flame. The files hold the orange one.
pub fn burn(art: &Art, flame: usize) {
    thread_local!(static ORANGE: RefCell<Vec<slint::Image>> = const { RefCell::new(Vec::new()) });
    let sets = [art.get_wings_dark(), art.get_wings_light(), art.get_small_wings_dark(), art.get_small_wings_light()];
    ORANGE.with_borrow_mut(|orange| {
        if orange.is_empty() {
            orange.extend(sets.iter().filter_map(|set| set.row_data(CINDER as usize)));
        }
        for (set, wing) in sets.iter().zip(orange.iter()) {
            let lit = match wing.to_rgba8().filter(|_| flame > 0) {
                Some(mut px) => {
                    for p in px.make_mut_slice() {
                        [p.r, p.g, p.b] = aflame([p.r, p.g, p.b], flame);
                    }
                    slint::Image::from_rgba8(px)
                }
                None => wing.clone(),
            };
            set.set_row_data(CINDER as usize, lit);
        }
    });
}

/// `side` x `side` RGBA pixels, not premultiplied.
#[derive(Clone)]
#[cfg_attr(not(windows), allow(dead_code))]
pub struct Pixels {
    pub side: usize,
    pub rgba: Vec<u8>,
}

/// The wing of the current material at `side` pixels, for a taskbar that is
/// `light` or not: in its colours while Yeager is `on`, grey while it is off.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn tray_wing(ui: &MainWindow, side: usize, light: bool, on: bool) -> Option<Pixels> {
    let art = Art::get(ui);
    let set = if light { art.get_small_wings_light() } else { art.get_small_wings_dark() };
    let mut wing = resized(&set.row_data(art.get_at() as usize)?, side)?;
    for p in wing.rgba.chunks_exact_mut(4) {
        let mut c = [p[0], p[1], p[2]];
        if !on {
            c = if light { [0x6a, 0x70, 0x7b] } else { [0xa9, 0xaf, 0xba] };
        }
        c = legible(c, light);
        p[..3].copy_from_slice(&c);
    }
    Some(wing)
}

/// The large wing, for the taskbar button and Alt+Tab.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn window_wing(ui: &MainWindow, side: usize, light: bool) -> Option<Pixels> {
    let art = Art::get(ui);
    let set = if light { art.get_wings_light() } else { art.get_wings_dark() };
    resized(&set.row_data(art.get_at() as usize)?, side)
}

fn luminance(c: [u8; 3]) -> f32 {
    let f = |v: u8| {
        let v = f32::from(v) / 255.0;
        if v <= 0.04045 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
    };
    0.2126 * f(c[0]) + 0.7152 * f(c[1]) + 0.0722 * f(c[2])
}

/// Moves a colour away from the taskbar's until it stands out 3 to 1 (WCAG
/// 1.4.11). Windows' own taskbars are about #f3f3f3 and #202020.
fn legible(mut c: [u8; 3], light: bool) -> [u8; 3] {
    for _ in 0..40 {
        let l = luminance(c) + 0.05;
        if (light && 0.94 / l >= 3.0) || (!light && l / 0.064 >= 3.0) {
            break;
        }
        c = c.map(|v| if light { (f32::from(v) * 0.95) as u8 } else { v + ((255 - v) / 12).max(1).min(255 - v) });
    }
    c
}

/// Averages the square picture down (or repeats pixels up) to `side`.
fn resized(image: &slint::Image, side: usize) -> Option<Pixels> {
    let from = image.to_rgba8()?;
    let n = from.width() as usize;
    if n == 0 || side == 0 || from.height() as usize != n {
        return None;
    }
    let px = from.as_slice();
    let step = n as f32 / side as f32;
    // How much of source pixel `i` lies under target pixel `t`.
    let cover = |t: usize, i: usize| ((t + 1) as f32 * step).min((i + 1) as f32) - (t as f32 * step).max(i as f32);
    let range = |t: usize| (t as f32 * step) as usize..(((t + 1) as f32 * step).ceil() as usize).min(n);
    let mut rgba = Vec::with_capacity(side * side * 4);
    for y in 0..side {
        for x in 0..side {
            let (mut sum, mut alpha, mut area) = ([0f32; 3], 0f32, 0f32);
            for sy in range(y) {
                for sx in range(x) {
                    let share = (cover(x, sx) * cover(y, sy)).max(0.0);
                    let p = px[sy * n + sx];
                    let a = share * f32::from(p.a);
                    area += share;
                    alpha += a;
                    for (s, c) in sum.iter_mut().zip([p.r, p.g, p.b]) {
                        *s += a * f32::from(c);
                    }
                }
            }
            rgba.extend(sum.map(|s| if alpha > 0.0 { (s / alpha).round() as u8 } else { 0 }));
            rgba.push((alpha / area.max(f32::EPSILON)).round() as u8);
        }
    }
    Some(Pixels { side, rgba })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flame_keeps_how_hot_a_coal_is() {
        assert_eq!(aflame(HEAT[0][1], 3), HEAT[3][1]);
        assert_eq!(aflame([0; 3], 2), [0; 3]);
        let blue = aflame([0xd9, 0x56, 0x0f], 3);
        assert!(blue[2] > blue[0], "{blue:?}");
    }

    #[test]
    fn a_season_is_the_default_while_it_lasts_and_porcelain_after_it() {
        let cfg = Config::default();
        for (day, shown) in [
            ((2026, 12, 27), TET),
            ((2027, 1, 7), TET),
            ((2027, 2, 13), TET),
            ((2027, 2, 14), 0),
            ((2027, 12, 24), CHRISTMAS),
            ((2028, 1, 7), 0),
            ((2028, 1, 26), TET),
        ] {
            assert_eq!(kind(&cfg, season(day)), shown, "{day:?}");
        }
    }

    #[test]
    fn the_former_material_comes_back_after_a_season() {
        for festive in [CHRISTMAS, TET] {
            let mut cfg = Config::default();
            pick(&mut cfg, 2, 0);
            assert_eq!(kind(&cfg, festive), festive, "picked in summer, so the season still comes");
            assert_eq!(kind(&cfg, 0), 2);
            pick(&mut cfg, 3, festive);
            assert_eq!(kind(&cfg, festive), 3);
            pick(&mut cfg, festive, festive);
            assert_eq!(kind(&cfg, festive), festive);
            assert_eq!(kind(&cfg, 0), 3);
        }
    }

    #[test]
    fn classic_stays_through_the_seasons_until_another_look_is_picked() {
        let mut cfg = Config::default();
        pick(&mut cfg, CLASSIC, TET);
        for season in [0, CHRISTMAS, TET] {
            assert_eq!(kind(&cfg, season), CLASSIC);
        }
        pick(&mut cfg, TET, TET);
        assert_eq!((kind(&cfg, TET), kind(&cfg, 0)), (TET, 0));
        pick(&mut cfg, CLASSIC, 0);
        pick(&mut cfg, 2, 0);
        assert_eq!((kind(&cfg, 0), kind(&cfg, TET)), (2, TET));
    }

    #[test]
    fn a_picked_accent_stays_and_none_is_aqua() {
        let mut cfg = Config::default();
        assert_eq!(accent(&cfg), AQUA);
        for picked in 0..=AQUA {
            pick_accent(&mut cfg, picked);
            assert_eq!(accent(&cfg), picked);
        }
        // Green to violet, as 1.13.0 saved them, and a number from nowhere.
        for (saved, shown) in [(1, 1), (4, 4), (0, AQUA), (200, AQUA)] {
            cfg.classic_accent = saved;
            assert_eq!(accent(&cfg), shown);
        }
    }

    #[test]
    fn turning_down_christmas_leaves_tet_alone() {
        let mut cfg = Config::default();
        pick(&mut cfg, 0, CHRISTMAS);
        assert_eq!(kind(&cfg, CHRISTMAS), 0);
        assert_eq!(kind(&cfg, TET), TET);
    }

    #[test]
    fn an_edited_file_cannot_name_an_unknown_material() {
        // 4 and 5 belong to a season, 9 to nothing.
        for (written, shown) in [(3, 3), (4, 0), (5, 0), (6, CINDER), (7, CLASSIC), (9, 0)] {
            let cfg = Config { material: Some(written), ..Config::default() };
            assert_eq!(kind(&cfg, 0), shown);
        }
    }

    #[test]
    fn every_colour_ends_up_legible_on_the_taskbar() {
        for c in [[0x35, 0xd8, 0xf5], [255, 255, 255], [0, 0, 0], [0x16, 0x50, 0xb8], [0x80, 0x80, 0x80]] {
            assert!(0.94 / (luminance(legible(c, true)) + 0.05) >= 3.0, "{c:?} on light");
            assert!((luminance(legible(c, false)) + 0.05) / 0.064 >= 3.0, "{c:?} on dark");
        }
    }

    #[test]
    fn shrinking_keeps_colour_and_coverage() {
        let mut from = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::new(6, 6);
        for (i, p) in from.make_mut_slice().iter_mut().enumerate() {
            *p = slint::Rgba8Pixel { r: 200, g: 10, b: 30, a: if i % 6 < 3 { 255 } else { 0 } };
        }
        let to = resized(&slint::Image::from_rgba8(from), 2).unwrap();
        assert_eq!(to.rgba[..8], [200, 10, 30, 255, 0, 0, 0, 0]);
    }
}
