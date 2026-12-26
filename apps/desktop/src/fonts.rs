//! Render with installed Windows fonts; no redistributed font binaries.
use eframe::egui::{FontData, FontDefinitions, FontFamily};

pub fn definitions() -> Result<FontDefinitions, marshal_core::MarshalError> {
    let mut definitions = FontDefinitions::empty();
    for (name, bytes) in marshal_platform::windows_ui_fonts()? {
        definitions
            .font_data
            .insert(name, FontData::from_owned(bytes).into());
    }
    definitions.families.insert(
        FontFamily::Proportional,
        vec!["segoeui.ttf".into(), "seguisym.ttf".into()],
    );
    definitions.families.insert(
        FontFamily::Monospace,
        vec!["consola.ttf".into(), "seguisym.ttf".into()],
    );
    Ok(definitions)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use ab_glyph::{Font, FontRef, FontVec, GlyphId, Point, ScaleFont};
    use eframe::egui::{Color32, Context, FontId};

    #[test]
    fn installed_fonts_render_headless_without_bundled_assets() {
        let ctx = eframe::egui::Context::default();
        ctx.set_fonts(super::definitions().unwrap());
        let _ = ctx.run(Default::default(), |ctx| {
            eframe::egui::CentralPanel::default().show(ctx, |ui| {
                let galley = ui.painter().layout_no_wrap(
                    "Marshal 0123 ✓".into(),
                    eframe::egui::FontId::proportional(14.0),
                    eframe::egui::Color32::BLACK,
                );
                assert!(galley.size().x > 20.0);
                assert!(!galley.rows.is_empty());
            });
        });
    }

    #[test]
    fn rejects_invalid_font_data_and_face_index() {
        assert!(FontRef::try_from_slice_and_index(&[], 0).is_err());
        let fonts = marshal_platform::windows_ui_fonts().unwrap();
        let bytes = &fonts[0].1;
        assert!(FontRef::try_from_slice_and_index(&bytes[..12], 0).is_err());
        assert!(FontRef::try_from_slice_and_index(bytes, u32::MAX).is_err());
    }

    #[test]
    fn installed_faces_map_measure_kern_and_draw() {
        let fonts = marshal_platform::windows_ui_fonts().unwrap();
        assert_eq!(fonts.len(), 3);
        for (file, bytes) in fonts {
            let sample = match file.as_str() {
                "segoeui.ttf" => 'M',
                "consola.ttf" => '0',
                "seguisym.ttf" => '✓',
                _ => panic!("unexpected Windows font {file}"),
            };
            let borrowed = FontRef::try_from_slice_and_index(&bytes, 0).unwrap();
            let face = FontVec::try_from_vec_and_index(bytes, 0).unwrap();
            let id = face.glyph_id(sample);
            assert_ne!(id, GlyphId(0));
            assert_eq!(borrowed.glyph_id(sample), id);
            assert!(face.codepoint_ids().any(|pair| pair == (id, sample)));
            assert_eq!(face.glyph_id('\u{10ffff}'), GlyphId(0));
            let em = face.units_per_em().unwrap();
            let height = face.height_unscaled();
            let design = face.as_scaled(height);
            assert!(em > 0.0 && design.ascent() > 0.0 && design.descent() < 0.0);
            assert_eq!(design.ascent() - design.descent(), height);
            assert!(design.line_gap().is_finite() && design.h_advance(id) > 0.0);
            let (a, v) = (face.glyph_id('A'), face.glyph_id('V'));
            if file == "segoeui.ttf" {
                assert!(design.kern(a, v) < 0.0);
                assert!(
                    design.h_advance(face.glyph_id('W')) > design.h_advance(face.glyph_id('i'))
                );
            } else if file == "consola.ttf" {
                assert_eq!(design.kern(a, v), 0.0);
                assert_eq!(design.h_advance(id), design.h_advance(face.glyph_id('i')));
            }
            let mut previous = 0;
            for size in [15.0, 30.0, 60.0] {
                let scaled = face.as_scaled(size);
                assert!(
                    (scaled.h_advance(id) - design.h_advance(id) * size / height).abs() < 0.001
                );
                assert!((scaled.kern(a, v) - design.kern(a, v) * size / height).abs() < 0.001);
                let glyph = id.with_scale_and_position(size, Point { x: 0.0, y: 0.0 });
                let outline = face.outline_glyph(glyph).unwrap();
                let rect = outline.px_bounds();
                let mut pixels = 0;
                outline.draw(|x, y, alpha| {
                    assert!((x as f32) < rect.width() && (y as f32) < rect.height());
                    assert!(alpha.is_finite());
                    pixels += usize::from(alpha > 0.0);
                });
                assert!(pixels > previous);
                previous = pixels;
                println!(
                    "{file} {sample} id={} em={em} height={height} AV={} size={size} ink={pixels}",
                    id.0,
                    design.kern(a, v)
                );
            }
        }
    }

    #[test]
    fn fallback_and_kerning_reach_the_egui_atlas() {
        let ctx = Context::default();
        let mut defs = super::definitions().unwrap();
        // Use the exact same glyph from a Symbol-only family as the reference.
        // Choose a real gap in the installed primary, independent of its revision.
        let face =
            |name: &str| FontRef::try_from_slice_and_index(&defs.font_data[name].font, 0).unwrap();
        let primary = face("segoeui.ttf");
        let symbols = face("seguisym.ttf");
        let missing = ['✓', '⚓', '☀', '☃', '☂', '♞']
            .into_iter()
            .find(|&c| primary.glyph_id(c) == GlyphId(0) && symbols.glyph_id(c) != GlyphId(0))
            .unwrap()
            .to_string();
        defs.families
            .insert(super::FontFamily::Monospace, vec!["seguisym.ttf".into()]);
        ctx.set_fonts(defs);
        let _ = ctx.run(Default::default(), |ctx| {
            let painter = ctx.debug_painter();
            let layout = |s: &str, font| painter.layout_no_wrap(s.into(), font, Color32::BLACK);
            let id = FontId::proportional(48.0);
            let av = layout("AV", id.clone());
            assert!(av.size().x < layout("A", id.clone()).size().x + layout("V", id).size().x);
            let symbol = layout(&missing, FontId::monospace(24.0));
            let normal = layout(&missing, FontId::proportional(24.0));
            assert_eq!(
                normal.rows[0].glyphs[0].uv_rect,
                symbol.rows[0].glyphs[0].uv_rect
            );
            let image = ctx.fonts(|f| f.image());
            for galley in [symbol, normal, av] {
                for glyph in &galley.rows[0].glyphs {
                    let uv = glyph.uv_rect;
                    assert!(glyph.advance_width > 0.0 && !uv.is_nothing());
                    assert!((uv.min[1]..uv.max[1])
                        .any(|y| (uv.min[0]..uv.max[0])
                            .any(|x| image[(x as usize, y as usize)] > 0.0)));
                }
            }
        });
    }
}
