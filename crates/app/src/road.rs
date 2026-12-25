//! Home's picture, drawn once for a material, a tone and a scale. Left to
//! Slint the drawings would be drawn again on every frame that moves them
//! (its cache is smaller than one of them), which is slow without a GPU.

use crate::{MainWindow, RouteArt};
use resvg::tiny_skia::{Pixmap, Transform};
use resvg::usvg;
use slint::{Global, Image, ModelRc, Rgba8Pixel, SharedPixelBuffer};
use std::cell::RefCell;
use std::rc::Rc;

macro_rules! drawings {
    ($($material:literal)*) => {
        [$([drawings!(@tone $material, "-light.svg"), drawings!(@tone $material, "-dark.svg")]),*]
    };
    (@tone $material:literal, $tone:literal) => {
        // The order `RouteArt.draw` promises in ui/home.slint.
        drawings!(@list $material, $tone, "ground" "lanes" "page" "wall" "pc" "sign" "gate")
    };
    (@list $material:literal, $tone:literal, $($what:literal)*) => {
        [$(include_str!(concat!("../ui/scene/", $what, "-", $material, $tone))),*]
    };
}

/// By material number, then light or dark, then layer.
static DRAWINGS: [[[&str; 7]; 2]; 7] = drawings!("porcelain" "glass" "paper" "ink" "wool" "lacquer" "cinder");

/// The place of `signpost` in a set; it is drawn apart, with a logo.
const SIGN: usize = 5;
/// The same for the gate, which holds the bars of all five levels.
const GATE: usize = 6;

const GLASS: usize = 1;

/// Where the layers stand on the map, as in ui/home.slint.
const PLACES: [(f32, f32); 7] = [(0.0, 0.0), (470.0, 262.0), (690.0, 60.0), (195.0, 5.0), (190.0, 345.0), (235.0, 262.0), (355.0, 230.0)];

/// The outline of a drawn object, for the pointer.
struct Shape {
    station: i32,
    left: f32,
    top: f32,
    pixels: SharedPixelBuffer<Rgba8Pixel>,
}

impl Shape {
    /// Whether it is drawn at a place of the map, or within `slack` of it.
    /// Its shadow does not count.
    fn covers(&self, x: f32, y: f32, slack: f32) -> bool {
        let solid = |dx: f32, dy: f32| {
            let (px, py) = (x - self.left + dx, y - self.top + dy);
            let (w, h) = (self.pixels.width(), self.pixels.height());
            px >= 0.0 && py >= 0.0 && (px as u32) < w && (py as u32) < h && self.pixels.as_slice()[(py as u32 * w + px as u32) as usize].a > 140
        };
        solid(0.0, 0.0)
            || slack > 0.0
                && [0.5, 1.0].iter().any(|k| {
                    let (a, b) = (slack * k, slack * k * 0.7);
                    [(a, 0.0), (-a, 0.0), (0.0, a), (0.0, -a), (b, b), (b, -b), (-b, b), (-b, -b)].iter().any(|&(dx, dy)| solid(dx, dy))
                })
    }
}

/// By the index of the server on the DNS page, for a dark and a light board.
fn logo(server: i32, dark: bool) -> Option<&'static str> {
    Some(match server {
        0 => include_str!("../../../assets/dns/cloudflare.svg"),
        1 => include_str!("../../../assets/dns/google-public-dns.svg"),
        2 => include_str!("../../../assets/dns/adguard-dns.svg"),
        3 => include_str!("../../../assets/dns/quad9.svg"),
        4 if dark => include_str!("../../../assets/dns/controld-dark.svg"),
        4 => include_str!("../../../assets/dns/controld.svg"),
        5 => include_str!("../../../assets/dns/opendns.svg"),
        _ => return None,
    })
}

/// The signpost with the logo on its upper board instead of a line.
fn signed(svg: &str, logo: &str) -> String {
    let (Some(from), Some(who)) = (svg.find("<g id=\"nobody\">"), svg.find("<g id=\"who\"")) else { return svg.into() };
    let Some(to) = svg[from..].find("</g>") else { return svg.into() };
    let place = svg[who..from].trim_end_matches("/>");
    format!("{}{place}>{logo}</g>{}", &svg[..who], &svg[from + to + 4..])
}

/// The gate with the bars of one level, or none.
fn barred(svg: &str, level: i32) -> String {
    let mut svg = svg.to_owned();
    for other in (1..=5).filter(|l| *l != level) {
        let Some(from) = svg.find(&format!("<g id=\"level{other}\">")) else { continue };
        let Some(to) = svg[from..].find("</g>") else { continue };
        svg.replace_range(from..from + to + 4, "");
    }
    svg
}

fn draw(svg: &str, scale: f32) -> SharedPixelBuffer<Rgba8Pixel> {
    let empty = SharedPixelBuffer::new(1, 1);
    let Ok(tree) = usvg::Tree::from_str(svg, &usvg::Options::default()) else { return empty };
    let size = tree.size();
    let (w, h) = ((size.width() * scale).round() as u32, (size.height() * scale).round() as u32);
    let Some(mut pixels) = Pixmap::new(w, h) else { return empty };
    let fit = Transform::from_scale(w as f32 / size.width(), h as f32 / size.height());
    resvg::render(&tree, fit, &mut pixels.as_mut());
    SharedPixelBuffer::clone_from_slice(pixels.data(), w, h)
}

/// The objects near to far, as the pointer meets them, with the stations'
/// numbers. Glass has nearly empty faces, so it takes the porcelain ones: they
/// have the same shape and are solid.
fn outlines(kind: usize) -> Vec<Shape> {
    let set = &DRAWINGS[if kind == GLASS { 0 } else { kind }][0];
    let shape = |(layer, station): (usize, i32)| Shape { station, left: PLACES[layer].0, top: PLACES[layer].1, pixels: draw(set[layer], 1.0) };
    [(4, 0), (SIGN, 1), (GATE, 2), (3, 4), (2, 5), (1, 3)].map(shape).into()
}

/// Draws the layers for whoever asks through `RouteArt.draw`. Call once, before
/// the window shows.
pub fn bind(ui: &MainWindow) {
    let last = RefCell::new(None);
    let shapes: Rc<RefCell<Vec<Shape>>> = Rc::default();
    let drawn_shapes = shapes.clone();
    RouteArt::get(ui).on_draw(move |kind, dark, scale| {
        let key = (kind.clamp(0, 6) as usize, dark, scale.clamp(0.5, 4.0));
        let mut last = last.borrow_mut();
        if let Some((_, layers)) = last.as_ref().filter(|(k, _)| *k == key) {
            return ModelRc::clone(layers);
        }
        let set = &DRAWINGS[key.0][usize::from(dark)];
        let drawn: Vec<_> = std::thread::scope(|s| {
            let work: Vec<_> = set.iter().map(|svg| s.spawn(move || draw(svg, key.2))).collect();
            work.into_iter().filter_map(|w| w.join().ok()).collect()
        });
        *drawn_shapes.borrow_mut() = outlines(key.0);
        let layers: Vec<Image> = drawn.into_iter().take(SIGN).map(Image::from_rgba8_premultiplied).collect();
        let layers = ModelRc::from(layers.as_slice());
        *last = Some((key, ModelRc::clone(&layers)));
        layers
    });
    RouteArt::get(ui).on_under(move |_, x, y, slack| {
        let shapes = shapes.borrow();
        shapes.iter().find(|s| s.covers(x, y, slack)).map_or(-1, |s| s.station)
    });
    RouteArt::get(ui).on_sign(one_of(SIGN, |svg, server, dark| logo(server, dark).map_or_else(|| svg.into(), |l| signed(svg, l))));
    RouteArt::get(ui).on_gate(one_of(GATE, |svg, level, _| barred(svg, level)));
}

/// Draws a layer that changes with a setting, and keeps the last one.
fn one_of(layer: usize, dressed: fn(&str, i32, bool) -> String) -> impl Fn(i32, bool, f32, i32) -> Image {
    let last = RefCell::new(None);
    move |kind, dark, scale, setting| {
        let key = (kind.clamp(0, 6) as usize, dark, scale.clamp(0.5, 4.0), setting);
        let mut last = last.borrow_mut();
        if let Some((_, image)) = last.as_ref().filter(|(k, _)| *k == key) {
            return Image::clone(image);
        }
        let svg = dressed(DRAWINGS[key.0][usize::from(dark)][layer], setting, dark);
        let image = Image::from_rgba8_premultiplied(draw(&svg, key.2));
        *last = Some((key, image.clone()));
        image
    }
}

#[cfg(test)]
mod tests {
    use super::{outlines, DRAWINGS};

    /// The pointer finds an object all over its picture, in every material. The
    /// paper wall is folded, so it covers the least.
    #[test]
    fn objects_answer_all_over_in_every_material() {
        let solid = |kind| outlines(kind).iter().map(|s| (s.station, s.pixels.as_slice().iter().filter(|p| p.a > 140).count())).collect::<Vec<_>>();
        let model = solid(0);
        for kind in 0..DRAWINGS.len() {
            for ((station, area), (_, whole)) in solid(kind).into_iter().zip(&model) {
                assert!(area * 100 >= whole * 75, "station {station} in material {kind}: {area} of {whole} pixels");
            }
        }
    }
}
