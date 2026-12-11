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
}
