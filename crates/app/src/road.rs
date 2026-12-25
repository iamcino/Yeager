//! Home's picture, drawn once for a material, a tone and a scale. Left to
//! Slint the drawings would be drawn again on every frame that moves them
//! (its cache is smaller than one of them), which is slow without a GPU.

use crate::{MainWindow, RouteArt};
use resvg::tiny_skia::{Pixmap, Transform};
use resvg::usvg;
use slint::{Global, Image, ModelRc, Rgba8Pixel, SharedPixelBuffer};
use std::cell::RefCell;

macro_rules! drawings {
    ($($material:literal)*) => {
        [$([drawings!(@tone $material, "-light.svg"), drawings!(@tone $material, "-dark.svg")]),*]
    };
    (@tone $material:literal, $tone:literal) => {
        // The order `RouteArt.draw` promises in ui/home.slint.
        drawings!(@list $material, $tone, "ground" "lanes" "page" "wall" "gate" "sign" "pc")
    };
    (@list $material:literal, $tone:literal, $($what:literal)*) => {
        [$(include_str!(concat!("../ui/scene/", $what, "-", $material, $tone))),*]
    };
}

/// By material number, then light or dark, then layer.
static DRAWINGS: [[[&str; 7]; 2]; 7] = drawings!("porcelain" "glass" "paper" "ink" "wool" "lacquer" "cinder");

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

/// Draws the layers for whoever asks through `RouteArt.draw`. Call once, before
/// the window shows.
pub fn bind(ui: &MainWindow) {
    let last = RefCell::new(None);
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
        let layers: Vec<Image> = drawn.into_iter().map(Image::from_rgba8_premultiplied).collect();
        let layers = ModelRc::from(layers.as_slice());
        *last = Some((key, ModelRc::clone(&layers)));
        layers
    });
}
