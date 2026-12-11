//! Offline ISO/IEC 18004 byte-mode QR encoder, versions 1-10, ECC level H.
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrError(pub &'static str);
impl fmt::Display for QrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for QrError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrCode {
    pub version: usize,
    pub size: usize,
    pub mask: usize,
    modules: Vec<bool>,
    functions: Vec<bool>,
}

// (number of short blocks, short block total codewords, short block data codewords,
//  number of long blocks). Long blocks have one more data and total codeword.
const BLOCKS: [(usize, usize, usize, usize); 10] = [
    (1, 26, 9, 0),
    (1, 44, 16, 0),
    (2, 35, 13, 0),
    (4, 25, 9, 0),
    (2, 33, 11, 2),
    (4, 43, 15, 0),
    (4, 39, 13, 1),
    (4, 40, 14, 2),
    (4, 36, 12, 4),
    (6, 43, 15, 2),
];

fn push_bits(bits: &mut Vec<bool>, value: usize, count: usize) {
    for bit in (0..count).rev() {
        bits.push((value >> bit) & 1 != 0);
    }
}
fn gf_multiply(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    for _ in 0..8 {
        if b & 1 != 0 {
            product ^= a;
        }
        let high = a & 0x80 != 0;
        a <<= 1;
        if high {
            a ^= 0x1d;
        }
        b >>= 1;
    }
    product
}
fn rs_remainder(data: &[u8], degree: usize) -> Vec<u8> {
    let mut divisor = vec![0; degree];
    divisor[degree - 1] = 1;
    let mut root = 1;
    for _ in 0..degree {
        for i in 0..degree {
            divisor[i] = gf_multiply(divisor[i], root);
            if i + 1 < degree {
                divisor[i] ^= divisor[i + 1];
            }
        }
        root = gf_multiply(root, 2);
    }
    let mut result = vec![0; degree];
    for &byte in data {
        let factor = byte ^ result[0];
        result.rotate_left(1);
        result[degree - 1] = 0;
        for (value, coefficient) in result.iter_mut().zip(&divisor) {
            *value ^= gf_multiply(*coefficient, factor);
        }
    }
    result
}

impl QrCode {
    pub const QUIET_ZONE: usize = 4;
    pub fn encode(text: &str) -> Result<Self, QrError> {
        let bytes = text.as_bytes();
        let version = (1..=10)
            .find(|&v| {
                let (short, _, data, long) = BLOCKS[v - 1];
                4 + if v < 10 { 8 } else { 16 } + bytes.len() * 8
                    <= (short * data + long * (data + 1)) * 8
            })
            .ok_or(QrError(
                "URL exceeds QR ECC-H capacity. Use at most 119 UTF-8 bytes or a shorter URL.",
            ))?;
        let (short, total, data, long) = BLOCKS[version - 1];
        let capacity = short * data + long * (data + 1);
        let mut bits = Vec::new();
        push_bits(&mut bits, 4, 4);
        push_bits(&mut bits, bytes.len(), if version < 10 { 8 } else { 16 });
        for &byte in bytes {
            push_bits(&mut bits, byte as usize, 8);
        }
        let terminator = (capacity * 8 - bits.len()).min(4);
        push_bits(&mut bits, 0, terminator);
        while bits.len() % 8 != 0 {
            bits.push(false);
        }
        let mut data_bytes: Vec<u8> = bits
            .chunks(8)
            .map(|chunk| chunk.iter().fold(0, |value, &b| (value << 1) | u8::from(b)))
            .collect();
        let mut pad = 0xec;
        while data_bytes.len() < capacity {
            data_bytes.push(pad);
            pad ^= 0xec ^ 0x11;
        }
        let mut blocks = Vec::new();
        let mut ecc = Vec::new();
        let mut offset = 0;
        for index in 0..short + long {
            let len = data + usize::from(index >= short);
            let block = data_bytes[offset..offset + len].to_vec();
            offset += len;
            ecc.push(rs_remainder(&block, total - data));
            blocks.push(block);
        }
        let mut codewords = Vec::new();
        for i in 0..=data {
            for block in &blocks {
                if let Some(&byte) = block.get(i) {
                    codewords.push(byte);
                }
            }
        }
        for i in 0..total - data {
            for block in &ecc {
                codewords.push(block[i]);
            }
        }
        let size = version * 4 + 17;
        let mut qr = Self {
            version,
            size,
            mask: 0,
            modules: vec![false; size * size],
            functions: vec![false; size * size],
        };
        qr.draw_functions();
        let mut bit_index = 0;
        let mut right = size - 1;
        let mut upward = true;
        while right > 0 {
            if right == 6 {
                right -= 1;
            }
            for row in 0..size {
                let y = if upward { size - 1 - row } else { row };
                for x in [right, right - 1] {
                    let index = y * size + x;
                    if !qr.functions[index] {
                        qr.modules[index] = bit_index < codewords.len() * 8
                            && codewords[bit_index / 8] >> (7 - bit_index % 8) & 1 != 0;
                        bit_index += 1;
                    }
                }
            }
            upward = !upward;
            right = right.saturating_sub(2);
        }
        let original = qr.modules.clone();
        let mut best = i32::MAX;
        let mut best_modules = original.clone();
        for mask in 0..8 {
            qr.modules.clone_from(&original);
            for y in 0..size {
                for x in 0..size {
                    if !qr.functions[y * size + x] && mask_bit(mask, x, y) {
                        qr.modules[y * size + x] ^= true;
                    }
                }
            }
            qr.draw_format(mask);
            let penalty = qr.penalty();
            if penalty < best {
                best = penalty;
                qr.mask = mask;
                best_modules.clone_from(&qr.modules);
            }
        }
        qr.modules = best_modules;
        Ok(qr)
    }
    pub fn dark(&self, x: usize, y: usize) -> bool {
        x < self.size && y < self.size && self.modules[y * self.size + x]
    }
    pub fn is_function(&self, x: usize, y: usize) -> bool {
        x < self.size && y < self.size && self.functions[y * self.size + x]
    }
    pub fn quiet_modules(&self) -> Vec<Vec<bool>> {
        let side = self.size + 2 * Self::QUIET_ZONE;
        let mut rows = vec![vec![false; side]; side];
        for y in 0..self.size {
            for x in 0..self.size {
                rows[y + 4][x + 4] = self.dark(x, y);
            }
        }
        rows
    }
    fn set(&mut self, x: usize, y: usize, dark: bool) {
        self.modules[y * self.size + x] = dark;
        self.functions[y * self.size + x] = true;
    }
    fn draw_functions(&mut self) {
        let n = self.size;
        for i in 0..n {
            self.set(6, i, i % 2 == 0);
            self.set(i, 6, i % 2 == 0);
        }
        for (cx, cy) in [(3, 3), (n - 4, 3), (3, n - 4)] {
            for dy in -4isize..=4 {
                for dx in -4isize..=4 {
                    let x = cx as isize + dx;
                    let y = cy as isize + dy;
                    if x >= 0 && y >= 0 && x < n as isize && y < n as isize {
                        let distance = dx.abs().max(dy.abs());
                        self.set(x as usize, y as usize, distance != 2 && distance != 4);
                    }
                }
            }
        }
        let positions: &[usize] = match self.version {
            1 => &[],
            2 => &[6, 18],
            3 => &[6, 22],
            4 => &[6, 26],
            5 => &[6, 30],
            6 => &[6, 34],
            7 => &[6, 22, 38],
            8 => &[6, 24, 42],
            9 => &[6, 26, 46],
            _ => &[6, 28, 50],
        };
        for (iy, &cy) in positions.iter().enumerate() {
            for (ix, &cx) in positions.iter().enumerate() {
                let last = positions.len() - 1;
                if (ix == 0 && (iy == 0 || iy == last)) || (ix == last && iy == 0) {
                    continue;
                }
                for dy in -2isize..=2 {
                    for dx in -2isize..=2 {
                        self.set(
                            (cx as isize + dx) as usize,
                            (cy as isize + dy) as usize,
                            dx.abs().max(dy.abs()) != 1,
                        );
                    }
                }
            }
        }
        self.draw_format(0);
        if self.version >= 7 {
            let mut rem = self.version;
            for _ in 0..12 {
                rem = (rem << 1) ^ ((rem >> 11) * 0x1f25);
            }
            let bits = (self.version << 12) | rem;
            for i in 0..18 {
                let a = n - 11 + i % 3;
                let b = i / 3;
                self.set(a, b, (bits >> i) & 1 != 0);
                self.set(b, a, (bits >> i) & 1 != 0);
            }
        }
    }
    fn draw_format(&mut self, mask: usize) {
        let data = (2 << 3) | mask; // H = 10.
        let mut rem = data;
        for _ in 0..10 {
            rem = (rem << 1) ^ ((rem >> 9) * 0x537);
        }
        let bits = ((data << 10) | rem) ^ 0x5412;
        let bit = |i| ((bits >> i) & 1) != 0;
        for i in 0..6 {
            self.set(8, i, bit(i));
        }
        self.set(8, 7, bit(6));
        self.set(8, 8, bit(7));
        self.set(7, 8, bit(8));
        for i in 9..15 {
            self.set(14 - i, 8, bit(i));
        }
        for i in 0..8 {
            self.set(self.size - 1 - i, 8, bit(i));
        }
        for i in 8..15 {
            self.set(8, self.size - 15 + i, bit(i));
        }
        self.set(8, self.size - 8, true);
    }
    fn penalty(&self) -> i32 {
        let mut score = 0;
        for vertical in [false, true] {
            for fixed in 0..self.size {
                let line: Vec<bool> = (0..self.size)
                    .map(|i| {
                        if vertical {
                            self.dark(fixed, i)
                        } else {
                            self.dark(i, fixed)
                        }
                    })
                    .collect();
                let mut run = 1;
                for i in 1..line.len() {
                    if line[i] == line[i - 1] {
                        run += 1;
                        if run == 5 {
                            score += 3;
                        } else if run > 5 {
                            score += 1;
                        }
                    } else {
                        run = 1;
                    }
                }
                // Quiet zone also supplies the four light modules at a boundary.
                let mut padded = vec![false; 4];
                padded.extend(&line);
                padded.extend([false; 4]);
                for window in padded.windows(11) {
                    if window
                        == [
                            true, false, true, true, true, false, true, false, false, false, false,
                        ]
                        || window
                            == [
                                false, false, false, false, true, false, true, true, true, false,
                                true,
                            ]
                    {
                        score += 40;
                    }
                }
            }
        }
        for y in 0..self.size - 1 {
            for x in 0..self.size - 1 {
                let dark = self.dark(x, y);
                if self.dark(x + 1, y) == dark
                    && self.dark(x, y + 1) == dark
                    && self.dark(x + 1, y + 1) == dark
                {
                    score += 3;
                }
            }
        }
        let dark = self.modules.iter().filter(|&&b| b).count() as i32;
        let total = self.modules.len() as i32;
        score + ((dark * 20 - total * 10).abs() / total) * 10
    }
}
fn mask_bit(mask: usize, x: usize, y: usize) -> bool {
    match mask {
        0 => (x + y).is_multiple_of(2),
        1 => y.is_multiple_of(2),
        2 => x.is_multiple_of(3),
        3 => (x + y).is_multiple_of(3),
        4 => (x / 3 + y / 2).is_multiple_of(2),
        5 => (x * y) % 2 + (x * y) % 3 == 0,
        6 => ((x * y) % 2 + (x * y) % 3).is_multiple_of(2),
        _ => ((x + y) % 2 + (x * y) % 3).is_multiple_of(2),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    #[test]
    fn deterministic_lan_and_public_ecc_h_matrices() {
        for url in ["http://192.0.2.1:54321", "https://example.org/preview"] {
            let qr = QrCode::encode(url).unwrap();
            assert_eq!(qr, QrCode::encode(url).unwrap());
            assert!((21..=57).contains(&qr.size));
            assert!(qr.mask < 8);
            for (ox, oy) in [(0, 0), (qr.size - 7, 0), (0, qr.size - 7)] {
                for y in 0..7 {
                    for x in 0..7 {
                        assert_eq!(
                            qr.dark(ox + x, oy + y),
                            x == 0
                                || y == 0
                                || x == 6
                                || y == 6
                                || ((2..=4).contains(&x) && (2..=4).contains(&y))
                        );
                    }
                }
            }
            let quiet = qr.quiet_modules();
            assert_eq!(quiet.len(), qr.size + 8);
            for (y, row) in quiet.iter().enumerate() {
                for (x, &dark) in row.iter().enumerate() {
                    if x < 4 || y < 4 || x >= qr.size + 4 || y >= qr.size + 4 {
                        assert!(!dark);
                    }
                }
            }
        }
    }
    #[test]
    fn capacity_boundaries_all_ten_versions() {
        let max = [7, 14, 24, 34, 44, 58, 64, 84, 98, 119];
        for (index, &capacity) in max.iter().enumerate() {
            assert_eq!(
                QrCode::encode(&"x".repeat(capacity)).unwrap().version,
                index + 1
            );
            if index < 9 {
                assert_eq!(
                    QrCode::encode(&"x".repeat(capacity + 1)).unwrap().version,
                    index + 2
                );
            }
        }
        assert!(QrCode::encode(&"x".repeat(120)).is_err());
        assert!(QrCode::encode(&"ی".repeat(60)).is_err());
    }
    #[test]
    fn reed_solomon_reference_and_zero_remainder() {
        let data = [32, 91, 11, 120, 209, 114, 220];
        let ecc = rs_remainder(&data, 10);
        let mut encoded = data.to_vec();
        encoded.extend(ecc);
        assert!(rs_remainder(&encoded, 10).iter().all(|&b| b == 0));
        assert_eq!(gf_multiply(0x53, 0xca), 0x8f);
    }
    #[test]
    #[ignore = "explicit offline decoder fixture export"]
    fn export_decoder_fixtures() {
        let Some(folder) = std::env::var_os("MARSHAL_QR_FIXTURES") else {
            return;
        };
        let folder = std::path::PathBuf::from(folder);
        std::fs::create_dir_all(&folder).unwrap();
        let mut fixtures = vec![
            "http://192.0.2.1:54321".to_string(),
            "https://example.org/preview".into(),
            "x".repeat(119),
        ];
        fixtures.extend([7, 14, 24, 34, 44, 58, 64, 84, 98, 119].map(|n| "x".repeat(n)));
        for (i, text) in fixtures.iter().enumerate() {
            let qr = QrCode::encode(text).unwrap();
            let rows = qr.quiet_modules();
            let mut pgm = format!("P2\n{} {}\n255\n", rows.len(), rows.len());
            for row in rows {
                for dark in row {
                    pgm.push_str(if dark { "0 " } else { "255 " });
                }
                pgm.push('\n');
            }
            std::fs::write(folder.join(format!("qr-{i}.pgm")), pgm).unwrap();
            std::fs::write(folder.join(format!("qr-{i}.txt")), text).unwrap();
        }
    }
}
