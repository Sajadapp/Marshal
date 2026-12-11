//! Shared vector scene for egui preview, SVG and offline PNG card exports.
use eframe::egui::{self, Color32, Pos2, Rect, Vec2};
use marshal_core::qr::QrCode;
use std::fmt::Write as _;

pub const CARD_WIDTH: f32 = 450.0;
pub const CARD_HEIGHT: f32 = 560.0;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Theme {
    #[default]
    Ocean,
    Emerald,
    Obsidian,
    Slate,
}
impl Theme {
    pub const ALL: [Self; 4] = [Self::Ocean, Self::Emerald, Self::Obsidian, Self::Slate];
    pub fn label(self) -> &'static str {
        match self {
            Self::Ocean => "Ocean Navy",
            Self::Emerald => "Emerald Studio",
            Self::Obsidian => "Obsidian Gold",
            Self::Slate => "Minimal Slate",
        }
    }
    fn colors(self) -> [Color32; 5] {
        let rgb = Color32::from_rgb;
        match self {
            Self::Ocean => [
                rgb(240, 247, 255),
                rgb(12, 32, 62),
                rgb(0, 91, 150),
                rgb(12, 32, 62),
                rgb(71, 92, 118),
            ],
            Self::Emerald => [
                rgb(241, 250, 245),
                rgb(5, 66, 48),
                rgb(0, 100, 85),
                rgb(5, 66, 48),
                rgb(69, 104, 90),
            ],
            // Keep the actual QR panel light for reliable ordinary-camera contrast.
            Self::Obsidian => [
                rgb(27, 29, 33),
                rgb(116, 77, 12),
                rgb(112, 75, 0),
                rgb(255, 216, 137),
                rgb(210, 196, 168),
            ],
            Self::Slate => [
                rgb(255, 255, 255),
                rgb(35, 43, 57),
                rgb(65, 56, 140),
                rgb(35, 43, 57),
                rgb(99, 111, 130),
            ],
        }
    }
}
#[derive(Debug, Clone)]
pub struct CardSpec {
    pub url: String,
    pub title: String,
    pub label: String,
    pub theme: Theme,
}
#[derive(Debug, Clone)]
enum Mark {
    Box {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        r: f32,
        color: Color32,
    },
    Dot {
        x: f32,
        y: f32,
        r: f32,
        color: Color32,
    },
    Text {
        x: f32,
        y: f32,
        size: f32,
        text: String,
        color: Color32,
        mono: bool,
    },
}
#[derive(Debug, Clone)]
pub struct CardScene {
    marks: Vec<Mark>,
}
fn initials(title: &str) -> String {
    let words: Vec<_> = title
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    let text: String = if words.len() > 1 {
        words
            .iter()
            .take(3)
            .filter_map(|s| s.chars().next())
            .collect()
    } else {
        title
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .take(3)
            .collect()
    };
    if text.is_empty() {
        "M".into()
    } else {
        text.to_uppercase().chars().take(3).collect()
    }
}
fn label_size(text: &str, max: f32) -> f32 {
    (370.0 / (text.chars().count().max(1) as f32 * 0.66))
        .min(max)
        .max(5.0)
}
impl CardScene {
    pub fn new(spec: &CardSpec) -> Result<Self, String> {
        validate_url(&spec.url)?;
        let qr = QrCode::encode(&spec.url).map_err(|e| e.to_string())?;
        let [bg, dots, eyes, text, muted] = spec.theme.colors();
        let white = Color32::WHITE;
        let mut marks = vec![
            Mark::Box {
                x: 0.0,
                y: 0.0,
                w: 450.0,
                h: 560.0,
                r: 20.0,
                color: bg,
            },
            Mark::Text {
                x: 225.0,
                y: 39.0,
                size: 11.0,
                text: "MARSHAL / MOBILE PREVIEW".into(),
                color: muted,
                mono: true,
            },
            Mark::Box {
                x: 25.0,
                y: 72.0,
                w: 400.0,
                h: 400.0,
                r: 16.0,
                color: white,
            },
        ];
        let cell = 384.0 / (qr.size + 8) as f32;
        let origin = 33.0 + 4.0 * cell;
        let top = 80.0 + 4.0 * cell;
        marks.push(Mark::Dot {
            x: 39.0,
            y: 39.0,
            r: 3.0,
            color: eyes,
        });
        let n = qr.size;
        let badge_width = (n as f32 * 0.16).min(7.0);
        let badge_height = (n as f32 * 0.10).min(4.0);
        let badge_x = n as f32 / 2.0 - badge_width / 2.0;
        let badge_y = n as f32 / 2.0 - badge_height / 2.0;
        // Dense versions have a central alignment pattern. Keep it intact; badge is in footer.
        let centered = !(0..n).any(|y| {
            (0..n).any(|x| {
                qr.is_function(x, y)
                    && (x as f32 + 0.5 - badge_x) >= 0.0
                    && (x as f32 + 0.5) < badge_x + badge_width
                    && (y as f32 + 0.5) >= badge_y
                    && (y as f32 + 0.5) < badge_y + badge_height
            })
        });
        for y in 0..n {
            for x in 0..n {
                let finder = (x < 7 && y < 7) || (x >= n - 7 && y < 7) || (x < 7 && y >= n - 7);
                if !qr.dark(x, y) || finder {
                    continue;
                }
                if centered
                    && x as f32 + 0.5 >= badge_x
                    && x as f32 + 0.5 < badge_x + badge_width
                    && y as f32 + 0.5 >= badge_y
                    && y as f32 + 0.5 < badge_y + badge_height
                {
                    continue;
                }
                let px = origin + x as f32 * cell;
                let py = top + y as f32 * cell;
                if qr.is_function(x, y) {
                    marks.push(Mark::Box {
                        x: px,
                        y: py,
                        w: cell,
                        h: cell,
                        r: 0.0,
                        color: dots,
                    });
                } else {
                    marks.push(Mark::Box {
                        x: px + 0.015 * cell,
                        y: py + 0.015 * cell,
                        w: 0.97 * cell,
                        h: 0.97 * cell,
                        r: 0.30 * cell,
                        color: dots,
                    });
                }
            }
        }
        for (x, y) in [(0, 0), (n - 7, 0), (0, n - 7)] {
            for (inset, width, r, color) in [
                (0.0, 7.0, 0.9, eyes),
                (1.0, 5.0, 0.5, white),
                (2.0, 3.0, 0.45, eyes),
            ] {
                marks.push(Mark::Box {
                    x: origin + (x as f32 + inset) * cell,
                    y: top + (y as f32 + inset) * cell,
                    w: width * cell,
                    h: width * cell,
                    r: r * cell,
                    color,
                });
            }
        }
        let (bx, by, bw, bh) = if centered {
            (
                origin + badge_x * cell,
                top + badge_y * cell,
                badge_width * cell,
                badge_height * cell,
            )
        } else {
            (201.0, 440.0, 48.0, 21.0)
        };
        marks.push(Mark::Box {
            x: bx,
            y: by,
            w: bw,
            h: bh,
            r: bh / 2.0,
            color: white,
        });
        marks.push(Mark::Text {
            x: bx + bw / 2.0,
            y: by + bh / 2.0,
            size: (bh * 0.53).min(bw / 2.5),
            text: initials(&spec.title),
            color: eyes,
            mono: true,
        });
        marks.push(Mark::Text {
            x: 225.0,
            y: 500.0,
            size: label_size(&spec.title, 23.0),
            text: spec.title.clone(),
            color: text,
            mono: false,
        });
        marks.push(Mark::Text {
            x: 225.0,
            y: 532.0,
            size: label_size(&spec.label, 13.0),
            text: spec.label.clone(),
            color: muted,
            mono: true,
        });
        Ok(Self { marks })
    }
    pub fn paint(&self, painter: &egui::Painter, origin: Pos2, scale: f32) {
        let pos = |x, y| origin + Vec2::new(x * scale, y * scale);
        for mark in &self.marks {
            match mark {
                Mark::Box {
                    x,
                    y,
                    w,
                    h,
                    r,
                    color,
                } => {
                    painter.rect_filled(
                        Rect::from_min_size(pos(*x, *y), Vec2::new(w * scale, h * scale)),
                        (*r * scale).round().clamp(0.0, 255.0) as u8,
                        *color,
                    );
                }
                Mark::Dot { x, y, r, color } => {
                    painter.circle_filled(pos(*x, *y), r * scale, *color);
                }
                Mark::Text {
                    x,
                    y,
                    size,
                    text,
                    color,
                    mono,
                } => {
                    let font = if *mono {
                        egui::FontId::monospace(size * scale)
                    } else {
                        egui::FontId::proportional(size * scale)
                    };
                    // Slight duplicate offset gives the title its semibold emphasis without external fonts.
                    painter.text(
                        pos(*x, *y),
                        egui::Align2::CENTER_CENTER,
                        text,
                        font.clone(),
                        *color,
                    );
                    if !mono {
                        painter.text(
                            pos(*x + 0.25, *y),
                            egui::Align2::CENTER_CENTER,
                            text,
                            font,
                            *color,
                        );
                    }
                }
            }
        }
    }
}
pub fn validate_url(url: &str) -> Result<(), String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| "Enter a complete http:// or https:// URL.".to_string())?;
    let host = rest.split('/').next().unwrap_or("");
    if host.is_empty()
        || url.chars().any(|c| c.is_control() || c.is_whitespace())
        || host.contains('@')
    {
        return Err("Enter a valid URL without spaces or embedded credentials.".into());
    }
    QrCode::encode(url).map(|_| ()).map_err(|e| e.to_string())
}
fn xml(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
fn css(color: Color32) -> String {
    format!("#{:02x}{:02x}{:02x}", color.r(), color.g(), color.b())
}
pub fn render_branded_qr_svg(spec: &CardSpec) -> Result<String, String> {
    let scene = CardScene::new(spec)?;
    let mut svg=format!("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"900\" height=\"1120\" viewBox=\"0 0 450 560\" role=\"img\"><title>{}</title>",xml(&spec.title));
    for mark in &scene.marks {
        match mark {
            Mark::Box {
                x,
                y,
                w,
                h,
                r,
                color,
            } => {
                let _=write!(svg,"<rect x=\"{x:.3}\" y=\"{y:.3}\" width=\"{w:.3}\" height=\"{h:.3}\" rx=\"{r:.3}\" fill=\"{}\"/>",css(*color));
            }
            Mark::Dot { x, y, r, color } => {
                let _ = write!(
                    svg,
                    "<circle cx=\"{x:.3}\" cy=\"{y:.3}\" r=\"{r:.3}\" fill=\"{}\"/>",
                    css(*color)
                );
            }
            Mark::Text {
                x,
                y,
                size,
                text,
                color,
                mono,
            } => {
                let _=write!(svg,"<text x=\"{x:.3}\" y=\"{y:.3}\" font-size=\"{size:.3}\" font-family=\"{}\" font-weight=\"{}\" fill=\"{}\" text-anchor=\"middle\" dominant-baseline=\"central\">{}</text>",if *mono {"monospace"}else{"sans-serif"},if *mono {"500"}else{"700"},css(*color),xml(text));
            }
        }
    }
    svg.push_str("</svg>");
    Ok(svg)
}

pub fn render_branded_qr_png(spec: &CardSpec) -> Result<Vec<u8>, String> {
    let scene = CardScene::new(spec)?;
    let ctx = egui::Context::default();
    let output = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(900.0, 1120.0))),
            ..Default::default()
        },
        |ctx| {
            scene.paint(
                &ctx.layer_painter(egui::LayerId::background()),
                Pos2::ZERO,
                2.0,
            );
        },
    );
    let mut textures = std::collections::HashMap::new();
    for (id, delta) in &output.textures_delta.set {
        let pixels: Vec<Color32> = match &delta.image {
            egui::ImageData::Color(image) => image.pixels.clone(),
            egui::ImageData::Font(image) => image.srgba_pixels(None).collect(),
        };
        textures.insert(*id, (delta.image.size(), pixels));
    }
    let meshes = ctx.tessellate(output.shapes, 1.0);
    let mut rgba = vec![255u8; 900 * 1120 * 4];
    for clipped in meshes {
        let egui::epaint::Primitive::Mesh(mesh) = clipped.primitive else {
            continue;
        };
        let Some((size, pixels)) = textures.get(&mesh.texture_id) else {
            return Err("QR font texture unavailable. Retry PNG export.".into());
        };
        for triangle in mesh.indices.as_chunks::<3>().0 {
            let a = mesh.vertices[triangle[0] as usize];
            let b = mesh.vertices[triangle[1] as usize];
            let c = mesh.vertices[triangle[2] as usize];
            let area = edge(a.pos, b.pos, c.pos);
            if area.abs() < 0.00001 {
                continue;
            }
            let minx = a
                .pos
                .x
                .min(b.pos.x)
                .min(c.pos.x)
                .max(clipped.clip_rect.min.x)
                .floor()
                .max(0.0) as usize;
            let maxx = a
                .pos
                .x
                .max(b.pos.x)
                .max(c.pos.x)
                .min(clipped.clip_rect.max.x)
                .ceil()
                .clamp(0.0, 900.0) as usize;
            let miny = a
                .pos
                .y
                .min(b.pos.y)
                .min(c.pos.y)
                .max(clipped.clip_rect.min.y)
                .floor()
                .max(0.0) as usize;
            let maxy = a
                .pos
                .y
                .max(b.pos.y)
                .max(c.pos.y)
                .min(clipped.clip_rect.max.y)
                .ceil()
                .clamp(0.0, 1120.0) as usize;
            for y in miny..maxy {
                for x in minx..maxx {
                    let p = Pos2::new(x as f32 + 0.5, y as f32 + 0.5);
                    let u = edge(b.pos, c.pos, p) / area;
                    let v = edge(c.pos, a.pos, p) / area;
                    let w = 1.0 - u - v;
                    if u < 0.0 || v < 0.0 || w < 0.0 {
                        continue;
                    }
                    let uv = a.uv.to_vec2() * u + b.uv.to_vec2() * v + c.uv.to_vec2() * w;
                    let tx = (uv.x * size[0] as f32)
                        .floor()
                        .clamp(0.0, (size[0] - 1) as f32) as usize;
                    let ty = (uv.y * size[1] as f32)
                        .floor()
                        .clamp(0.0, (size[1] - 1) as f32) as usize;
                    let tex = pixels[ty * size[0] + tx].to_array();
                    let ac = a.color.to_array();
                    let bc = b.color.to_array();
                    let cc = c.color.to_array();
                    let color = std::array::from_fn::<_, 4, _>(|i| {
                        (ac[i] as f32 * u + bc[i] as f32 * v + cc[i] as f32 * w) * tex[i] as f32
                            / 255.0
                    });
                    let offset = (y * 900 + x) * 4;
                    let alpha = color[3] / 255.0;
                    for i in 0..3 {
                        rgba[offset + i] = (color[i] + rgba[offset + i] as f32 * (1.0 - alpha))
                            .clamp(0.0, 255.0) as u8;
                    }
                    rgba[offset + 3] = 255;
                }
            }
        }
    }
    Ok(encode_png(900, 1120, &rgba))
}
fn edge(a: Pos2, b: Pos2, p: Pos2) -> f32 {
    (b.x - a.x) * (p.y - a.y) - (b.y - a.y) * (p.x - a.x)
}
fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc = 0xffff_ffffu32;
    for &byte in kind.iter().chain(data) {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 != 0 { 0xedb8_8320 } else { 0 };
        }
    }
    out.extend_from_slice(&(!crc).to_be_bytes());
}
fn encode_png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let mut raw = Vec::new();
    for row in rgba.chunks(width as usize * 4) {
        raw.push(0);
        raw.extend_from_slice(row);
    }
    let mut zlib = vec![0x78, 0x01];
    let blocks = raw.chunks(65535);
    let count = blocks.len();
    for (i, block) in blocks.enumerate() {
        zlib.push(u8::from(i + 1 == count));
        let len = block.len() as u16;
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(block);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in &raw {
        a = (a + byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    zlib.extend_from_slice(&((b << 16) | a).to_be_bytes());
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut header = Vec::new();
    header.extend(width.to_be_bytes());
    header.extend(height.to_be_bytes());
    header.extend([8, 6, 0, 0, 0]);
    png_chunk(&mut out, b"IHDR", &header);
    png_chunk(&mut out, b"IDAT", &zlib);
    png_chunk(&mut out, b"IEND", &[]);
    out
}
pub fn export_name(title: &str) -> String {
    let name: String = title
        .chars()
        .filter(char::is_ascii)
        .map(|c| c.to_ascii_lowercase())
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .take(48)
        .collect();
    if name.is_empty() {
        "qr-card".into()
    } else {
        format!("qr-{name}")
    }
}
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    fn spec(theme: Theme) -> CardSpec {
        CardSpec {
            url: "https://example.org/preview".into(),
            title: "Studio <A> & B".into(),
            label: "example.test/?a=1&b=2".into(),
            theme,
        }
    }
    #[test]
    fn svg_has_safe_labels_and_four_themes() {
        for theme in Theme::ALL {
            let svg = render_branded_qr_svg(&spec(theme)).unwrap();
            assert!(svg.starts_with("<svg "));
            assert!(svg.ends_with("</svg>"));
            assert!(svg.contains("Studio &lt;A&gt; &amp; B"));
            assert!(svg.contains("a=1&amp;b=2"));
        }
    }
    #[test]
    fn png_is_high_resolution_and_has_valid_signature() {
        let png = render_branded_qr_png(&spec(Theme::Ocean)).unwrap();
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(png.len() > 10000);
        assert_eq!(&png[16..20], &900u32.to_be_bytes());
        assert_eq!(&png[20..24], &1120u32.to_be_bytes());
    }
    #[test]
    fn export_names_and_url_validation_are_safe() {
        assert_eq!(export_name("../CON: <script>"), "qr-conscript");
        assert_eq!(export_name("فارسی"), "qr-card");
        for url in [
            "javascript:alert(1)",
            "https://",
            "https://user:pass@site.test",
            "http://x.test/\n",
        ] {
            assert!(validate_url(url).is_err());
        }
    }
    #[test]
    #[ignore = "explicit offline card export for independent decoding"]
    fn export_decoder_cards() {
        let folder = std::path::PathBuf::from(std::env::var_os("MARSHAL_QR_FIXTURES").unwrap());
        std::fs::create_dir_all(&folder).unwrap();
        for (i, theme) in Theme::ALL.iter().enumerate() {
            let s = spec(*theme);
            std::fs::write(
                folder.join(format!("card-{i}.svg")),
                render_branded_qr_svg(&s).unwrap(),
            )
            .unwrap();
            std::fs::write(
                folder.join(format!("card-{i}.png")),
                render_branded_qr_png(&s).unwrap(),
            )
            .unwrap();
        }
    }
}
