//! Only the ab_glyph surface used by epaint 0.31.1. See ADR-0023.
//! Skrifa owns the bytes and cached tables. epaint owns fallback and atlas placement.
#![forbid(unsafe_code)]
#![warn(clippy::unwrap_used, clippy::expect_used, clippy::panic_in_result_fn)]

pub use ab_glyph_rasterizer::Point;
use ab_glyph_rasterizer::{point, Rasterizer};
use skrifa::{
    font::metrics::LineBox,
    raw::{tables::kern::SubtableKind, TableProvider},
    DrawMemory, PathSink, ScalerFont,
};
use std::{fmt, sync::Arc};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GlyphId(pub u16);
impl GlyphId {
    fn raw(self) -> skrifa::GlyphId {
        skrifa::GlyphId::new(self.0.into())
    }
    pub fn with_scale_and_position(self, height: f32, origin: Point) -> Glyph {
        Glyph {
            id: self,
            height,
            origin,
        }
    }
}
pub struct Glyph {
    id: GlyphId,
    height: f32,
    origin: Point,
}

#[derive(Debug)]
pub struct InvalidFont {
    index: u32,
    reason: &'static str,
}
impl fmt::Display for InvalidFont {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "cannot load face {} ({}). Check the installed Windows font",
            self.index, self.reason
        )
    }
}
impl std::error::Error for InvalidFont {}

#[derive(Clone)]
pub struct FontArc {
    scaler: Arc<ScalerFont>,
    line: LineBox<f32>,
}
// Both constructors return a shared owned face. No borrowed data escapes.
pub type FontRef = FontArc;
pub type FontVec = FontArc;
impl FontArc {
    pub fn try_from_slice_and_index(bytes: &[u8], index: u32) -> Result<Self, InvalidFont> {
        Self::try_from_vec_and_index(bytes.to_vec(), index)
    }
    pub fn try_from_vec_and_index(bytes: Vec<u8>, index: u32) -> Result<Self, InvalidFont> {
        let invalid = |reason| InvalidFont { index, reason };
        let font =
            skrifa::Font::new(bytes, index).ok_or_else(|| invalid("invalid font or index"))?;
        let metrics = font.metrics();
        if !(16..=16384).contains(&metrics.raw_units_per_em)
            || !(1..=65536).contains(&metrics.num_glyphs)
            || font.tables().hmtx().is_err()
            || font.tables().cmap().is_err()
        {
            return Err(invalid(
                "invalid units, glyph count, horizontal metrics or character map",
            ));
        }
        let scaler = Arc::new(ScalerFont::unhinted(font, None));
        let line = scaler
            .metrics()
            .h_line()
            .ok_or_else(|| invalid("missing horizontal line metrics"))?;
        if line.ascender <= line.descender || scaler.outline_source().is_none() {
            return Err(invalid("empty line or missing outlines"));
        }
        Ok(Self { scaler, line })
    }
    fn mapped(&self, id: skrifa::GlyphId) -> Option<GlyphId> {
        let n = id.to_u32();
        (n != 0 && n < self.scaler.font().num_glyphs()).then_some(GlyphId(n as u16))
    }
    pub fn codepoint_ids(&self) -> impl Iterator<Item = (GlyphId, char)> + '_ {
        self.scaler
            .font()
            .charmap()
            .unicodes()
            .filter_map(|(c, g)| Some((self.mapped(g)?, char::from_u32(c)?)))
    }
}

pub trait Font {
    fn units_per_em(&self) -> Option<f32>;
    fn height_unscaled(&self) -> f32;
    fn glyph_id(&self, c: char) -> GlyphId;
    fn as_scaled(&self, height: f32) -> Scaled<'_>;
    fn outline_glyph(&self, glyph: Glyph) -> Option<Outline>;
}
impl Font for FontArc {
    fn units_per_em(&self) -> Option<f32> {
        Some(self.scaler.font().units_per_em().into())
    }
    fn height_unscaled(&self) -> f32 {
        self.line.ascender - self.line.descender
    }
    fn glyph_id(&self, c: char) -> GlyphId {
        self.scaler
            .font()
            .charmap()
            .map_unicode(c)
            .and_then(|g| self.mapped(g))
            .unwrap_or(GlyphId(0))
    }
    fn as_scaled(&self, height: f32) -> Scaled<'_> {
        // epaint already multiplied the requested em size by height / units_per_em.
        Scaled {
            face: self,
            factor: height / self.height_unscaled(),
        }
    }
    fn outline_glyph(&self, Glyph { id, height, origin }: Glyph) -> Option<Outline> {
        let scale = self.as_scaled(height).factor;
        let ink = self.scaler.linear_glyph_metrics().extents(id.raw())?;
        // Y points upward in the font, downward in the atlas. Round the outer edges out.
        let bounds = Rect {
            min: point(
                (origin.x + ink.x_bearing * scale).floor(),
                (origin.y - ink.y_bearing * scale).floor(),
            ),
            max: point(
                (origin.x + (ink.x_bearing + ink.width) * scale).ceil(),
                (origin.y - (ink.y_bearing - ink.height) * scale).ceil(),
            ),
        };
        // Bound temporary coverage memory to a single minimum-width epaint atlas tile.
        if !(1.0..=1024.0).contains(&bounds.width()) || !(1.0..=1024.0).contains(&bounds.height()) {
            return None;
        }
        let mut pen = Pen {
            ras: Rasterizer::new(bounds.width() as usize, bounds.height() as usize),
            scale,
            offset: origin - bounds.min,
            start: origin,
            last: origin,
        };
        self.scaler
            .outline(id.raw())?
            .draw(DrawMemory::Scratch, &mut pen)
            .ok()?;
        Some(Outline(bounds, pen.ras))
    }
}

pub struct Scaled<'a> {
    face: &'a FontArc,
    factor: f32,
}
pub trait ScaleFont {
    fn ascent(&self) -> f32;
    fn descent(&self) -> f32;
    fn line_gap(&self) -> f32;
    fn h_advance(&self, id: GlyphId) -> f32;
    fn kern(&self, left: GlyphId, right: GlyphId) -> f32;
}
impl ScaleFont for Scaled<'_> {
    fn ascent(&self) -> f32 {
        self.face.line.ascender * self.factor
    }
    fn descent(&self) -> f32 {
        self.face.line.descender * self.factor
    }
    fn line_gap(&self) -> f32 {
        self.face.line.line_gap * self.factor
    }
    fn h_advance(&self, id: GlyphId) -> f32 {
        self.face.scaler.font().glyph_metrics().h_advance(id.raw()) * self.factor
    }
    fn kern(&self, left: GlyphId, right: GlyphId) -> f32 {
        // Match the old first horizontal, non-variable pair lookup. No state machine or GPOS shaping.
        let Ok(kern) = self.face.scaler.font().tables().kern() else {
            return 0.0;
        };
        let (l, r) = (left.raw(), right.raw());
        let value = kern
            .subtables()
            .flatten()
            .filter(|s| s.is_horizontal() && !s.is_variable())
            .find_map(|s| match s.kind().ok()? {
                SubtableKind::Format0(t) => t.kerning(l, r),
                SubtableKind::Format2(t) => t.kerning(l, r),
                SubtableKind::Format3(t) => t.kerning(l, r),
                SubtableKind::Format1(_) => None,
            });
        value.unwrap_or_default() as f32 * self.factor
    }
}

#[derive(Clone, Copy)]
pub struct Rect {
    pub min: Point,
    pub max: Point,
}
impl Rect {
    pub fn width(self) -> f32 {
        self.max.x - self.min.x
    }
    pub fn height(self) -> f32 {
        self.max.y - self.min.y
    }
}
pub struct Outline(Rect, Rasterizer);
impl Outline {
    pub fn px_bounds(&self) -> Rect {
        self.0
    }
    pub fn draw(&self, f: impl FnMut(u32, u32, f32)) {
        self.1.for_each_pixel_2d(f)
    }
}
struct Pen {
    ras: Rasterizer,
    scale: f32,
    offset: Point,
    start: Point,
    last: Point,
}
impl Pen {
    fn p(&self, x: f32, y: f32) -> Point {
        point(x * self.scale, -y * self.scale) + self.offset
    }
}
impl PathSink for Pen {
    fn move_to(&mut self, x: f32, y: f32) {
        self.last = self.p(x, y);
        self.start = self.last;
    }
    fn line_to(&mut self, x: f32, y: f32) {
        let p = self.p(x, y);
        self.ras.draw_line(self.last, p);
        self.last = p;
    }
    fn quad_to(&mut self, a: f32, b: f32, x: f32, y: f32) {
        let p = self.p(x, y);
        self.ras.draw_quad(self.last, self.p(a, b), p);
        self.last = p;
    }
    fn curve_to(&mut self, a: f32, b: f32, c: f32, d: f32, x: f32, y: f32) {
        let p = self.p(x, y);
        self.ras
            .draw_cubic(self.last, self.p(a, b), self.p(c, d), p);
        self.last = p;
    }
    fn close(&mut self) {
        if self.last != self.start {
            self.ras.draw_line(self.last, self.start);
            self.last = self.start;
        }
    }
}
