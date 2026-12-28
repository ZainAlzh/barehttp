//! Pure-Rust RFC 1952 (gzip) and RFC 1951 (DEFLATE) bounded decompressor.
//!
//! Supports stored, fixed-Huffman, and dynamic-Huffman blocks with CRC-32 and ISIZE verification,
//! a 32 KiB sliding window, and a strict output byte cap so compressed responses cannot exhaust
//! memory.

use std::fmt;

/// Errors returned while decoding a gzip stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GzipError {
    InvalidHeader,
    UnsupportedMethod,
    InvalidDeflate(&'static str),
    CrcMismatch,
    SizeMismatch,
    Truncated,
    OutputLimitExceeded,
}

impl fmt::Display for GzipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GzipError::InvalidHeader => f.write_str("invalid gzip header"),
            GzipError::UnsupportedMethod => f.write_str("unsupported gzip compression method"),
            GzipError::InvalidDeflate(why) => write!(f, "invalid deflate stream: {why}"),
            GzipError::CrcMismatch => f.write_str("gzip CRC-32 mismatch"),
            GzipError::SizeMismatch => f.write_str("gzip uncompressed size mismatch"),
            GzipError::Truncated => f.write_str("truncated gzip stream"),
            GzipError::OutputLimitExceeded => f.write_str("gzip output exceeded size limit"),
        }
    }
}

impl std::error::Error for GzipError {}

/// Decodes a complete RFC 1952 gzip payload (including concatenated members) with an upper bound on
/// total decompressed bytes.
pub fn decompress(input: &[u8], max_output: usize) -> Result<Vec<u8>, GzipError> {
    if input.len() < 18 {
        return Err(GzipError::Truncated);
    }
    if input[0] != 0x1F || input[1] != 0x8B {
        return Err(GzipError::InvalidHeader);
    }
    if input[2] != 8 {
        return Err(GzipError::UnsupportedMethod);
    }
    // Untrusted ISIZE hint from the trailer: bound initial pre-allocation tightly so malformed or
    // adversarial payloads cannot trigger heap amplification before DEFLATE bytes are decoded.
    let at = input.len() - 4;
    let claimed =
        u32::from_le_bytes([input[at], input[at + 1], input[at + 2], input[at + 3]]) as usize;
    let initial_cap = claimed
        .min(max_output)
        .min(input.len().saturating_mul(8))
        .min(INITIAL_RESERVE_MAX);
    let mut out = Vec::with_capacity(initial_cap);
    let mut pos = 0;
    while pos < input.len() {
        pos = decompress_member(input, pos, &mut out, max_output)?;
    }
    Ok(out)
}

/// Decodes a complete RFC 1952 gzip payload while refusing any output past `max_bytes` before
/// allocating beyond the cap.
pub fn gunzip_capped(input: &[u8], max_bytes: usize) -> Result<Vec<u8>, GzipError> {
    decompress(input, max_bytes)
}

/// Maximum initial buffer reservation from an untrusted gzip `ISIZE` trailer; valid streams larger
/// than this grow incrementally up to `max_output`.
const INITIAL_RESERVE_MAX: usize = 1024 * 1024;

fn decompress_member(
    input: &[u8],
    start: usize,
    out: &mut Vec<u8>,
    max_output: usize,
) -> Result<usize, GzipError> {
    if input.len().saturating_sub(start) < 18 {
        return Err(GzipError::Truncated);
    }
    if input[start] != 0x1F || input[start + 1] != 0x8B {
        return Err(GzipError::InvalidHeader);
    }
    if input[start + 2] != 8 {
        return Err(GzipError::UnsupportedMethod);
    }
    let flags = input[start + 3];
    // Reserved flags (bits 5..7) must be zero per RFC 1952 §2.3.1.2.
    if flags & 0xE0 != 0 {
        return Err(GzipError::InvalidHeader);
    }
    let mut idx = start + 10;
    // FEXTRA
    if flags & 0x04 != 0 {
        if input.len().saturating_sub(idx) < 2 {
            return Err(GzipError::Truncated);
        }
        let xlen = u16::from_le_bytes([input[idx], input[idx + 1]]) as usize;
        idx += 2;
        if input.len().saturating_sub(idx) < xlen {
            return Err(GzipError::Truncated);
        }
        idx += xlen;
    }
    // FNAME (zero-terminated)
    if flags & 0x08 != 0 {
        let nul = input[idx..]
            .iter()
            .position(|&b| b == 0)
            .ok_or(GzipError::Truncated)?;
        idx += nul + 1;
    }
    // FCOMMENT (zero-terminated)
    if flags & 0x10 != 0 {
        let nul = input[idx..]
            .iter()
            .position(|&b| b == 0)
            .ok_or(GzipError::Truncated)?;
        idx += nul + 1;
    }
    // FHCRC
    if flags & 0x02 != 0 {
        if input.len().saturating_sub(idx) < 2 {
            return Err(GzipError::Truncated);
        }
        let expected = u16::from_le_bytes([input[idx], input[idx + 1]]);
        let actual = (crc32(&input[start..idx]) & 0xFFFF) as u16;
        if expected != actual {
            return Err(GzipError::InvalidHeader);
        }
        idx += 2;
    }

    let member_out_start = out.len();
    let mut reader = BitReader::new(&input[idx..]);
    inflate_deflate(&mut reader, out, member_out_start, max_output)?;
    reader.align_byte();
    let trailer_pos = idx + reader.bytes_consumed();
    if input.len().saturating_sub(trailer_pos) < 8 {
        return Err(GzipError::Truncated);
    }
    let expected_crc = u32::from_le_bytes([
        input[trailer_pos],
        input[trailer_pos + 1],
        input[trailer_pos + 2],
        input[trailer_pos + 3],
    ]);
    let expected_size = u32::from_le_bytes([
        input[trailer_pos + 4],
        input[trailer_pos + 5],
        input[trailer_pos + 6],
        input[trailer_pos + 7],
    ]);
    let produced = &out[member_out_start..];
    if crc32(produced) != expected_crc {
        return Err(GzipError::CrcMismatch);
    }
    if (produced.len() as u32) != expected_size {
        return Err(GzipError::SizeMismatch);
    }
    Ok(trailer_pos + 8)
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_count: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    #[inline]
    fn fill(&mut self) {
        while self.bit_count <= 56 && self.byte_pos < self.data.len() {
            self.bit_buf |= u64::from(self.data[self.byte_pos]) << self.bit_count;
            self.byte_pos += 1;
            self.bit_count += 8;
        }
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> Result<u32, GzipError> {
        if n == 0 {
            return Ok(0);
        }
        if self.bit_count < n {
            self.fill();
            if self.bit_count < n {
                return Err(GzipError::Truncated);
            }
        }
        let val = (self.bit_buf & ((1u64 << n) - 1)) as u32;
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(val)
    }

    #[inline]
    fn peek_bits(&mut self, n: u32) -> u32 {
        if self.bit_count < n {
            self.fill();
        }
        (self.bit_buf & ((1u64 << n) - 1)) as u32
    }

    #[inline]
    fn consume_bits(&mut self, n: u32) -> Result<(), GzipError> {
        if self.bit_count < n {
            return Err(GzipError::Truncated);
        }
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(())
    }

    fn align_byte(&mut self) {
        let drop_bits = self.bit_count % 8;
        self.bit_buf >>= drop_bits;
        self.bit_count -= drop_bits;
    }

    fn read_aligned_u16(&mut self) -> Result<u16, GzipError> {
        self.align_byte();
        let lo = self.read_bits(8)? as u8;
        let hi = self.read_bits(8)? as u8;
        Ok(u16::from_le_bytes([lo, hi]))
    }

    fn read_aligned_bytes(&mut self, len: usize, dst: &mut Vec<u8>) -> Result<(), GzipError> {
        self.align_byte();
        let mut remaining = len;
        while remaining > 0 && self.bit_count >= 8 {
            dst.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
            remaining -= 1;
        }
        if remaining > 0 {
            if self.byte_pos + remaining > self.data.len() {
                return Err(GzipError::Truncated);
            }
            dst.extend_from_slice(&self.data[self.byte_pos..self.byte_pos + remaining]);
            self.byte_pos += remaining;
        }
        Ok(())
    }

    fn bytes_consumed(&self) -> usize {
        self.byte_pos - (self.bit_count as usize / 8)
    }
}

/// Canonical Huffman table with direct 9-bit lookup and overflow fallback up to 15 bits.
struct HuffmanTable {
    max_bits: u32,
    counts: [u16; 16],
    symbols: Vec<u16>,
    /// Fast lookup for codes <= 9 bits: `(symbol << 4) | bit_len`, or `0` when longer.
    fast: [u16; 512],
}

impl HuffmanTable {
    fn from_lengths(lengths: &[u8]) -> Result<Self, GzipError> {
        let mut counts = [0u16; 16];
        let mut max_bits = 0u32;
        for &len in lengths {
            if len > 15 {
                return Err(GzipError::InvalidDeflate("code length > 15"));
            }
            if len > 0 {
                counts[len as usize] += 1;
                max_bits = max_bits.max(u32::from(len));
            }
        }
        if max_bits == 0 {
            return Ok(Self {
                max_bits: 0,
                counts,
                symbols: Vec::new(),
                fast: [0; 512],
            });
        }
        // Check over-subscribed Kraft inequality.
        let mut left: i32 = 1;
        for &count in counts.iter().skip(1) {
            left = (left << 1) - i32::from(count);
            if left < 0 {
                return Err(GzipError::InvalidDeflate("over-subscribed Huffman tree"));
            }
        }
        let mut offsets = [0u16; 16];
        let mut total = 0u16;
        for bits in 1..=15 {
            offsets[bits] = total;
            total += counts[bits];
        }
        let mut symbols = vec![0u16; total as usize];
        let mut next_code = [0u32; 16];
        let mut code = 0u32;
        for bits in 1..=15 {
            code = (code + u32::from(counts[bits - 1])) << 1;
            next_code[bits] = code;
        }
        let mut fast = [0u16; 512];
        for (sym, &len) in lengths.iter().enumerate() {
            if len == 0 {
                continue;
            }
            let l = len as usize;
            let idx = offsets[l] as usize;
            symbols[idx] = sym as u16;
            offsets[l] += 1;

            let c = next_code[l];
            next_code[l] += 1;
            if l <= 9 {
                let rev = reverse_bits(c, l as u32) as usize;
                let step = 1usize << l;
                let entry = ((sym as u16) << 4) | (l as u16);
                let mut slot = rev;
                while slot < 512 {
                    fast[slot] = entry;
                    slot += step;
                }
            }
        }
        Ok(Self {
            max_bits,
            counts,
            symbols,
            fast,
        })
    }

    #[inline]
    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, GzipError> {
        if self.max_bits == 0 {
            return Err(GzipError::InvalidDeflate("empty Huffman table"));
        }
        let peek = reader.peek_bits(9) as usize;
        let fast = self.fast[peek];
        if fast != 0 {
            let bits = u32::from(fast & 0x0F);
            reader.consume_bits(bits)?;
            return Ok(fast >> 4);
        }
        // Slow path for 10..=15-bit codes.
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..=15 {
            code |= reader.read_bits(1)? as i32;
            let count = i32::from(self.counts[len]);
            if code - count < first {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(GzipError::InvalidDeflate("invalid Huffman code"))
    }
}

fn reverse_bits(mut v: u32, bits: u32) -> u32 {
    let mut out = 0u32;
    for _ in 0..bits {
        out = (out << 1) | (v & 1);
        v >>= 1;
    }
    out
}

/// The fixed-Huffman tables (RFC 1951 §3.2.6), built once.
fn fixed_tables() -> &'static (HuffmanTable, HuffmanTable) {
    static FIXED: std::sync::OnceLock<(HuffmanTable, HuffmanTable)> = std::sync::OnceLock::new();
    FIXED.get_or_init(|| {
        let mut lit_len = [0u8; 288];
        lit_len[..144].fill(8);
        lit_len[144..256].fill(9);
        lit_len[256..280].fill(7);
        lit_len[280..288].fill(8);
        let dist = [5u8; 32];
        (
            HuffmanTable::from_lengths(&lit_len).expect("fixed literal table"),
            HuffmanTable::from_lengths(&dist).expect("fixed distance table"),
        )
    })
}

fn read_dynamic_tables(
    reader: &mut BitReader<'_>,
) -> Result<(HuffmanTable, HuffmanTable), GzipError> {
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 32 {
        return Err(GzipError::InvalidDeflate("invalid dynamic header counts"));
    }
    let mut cl_lengths = [0u8; 19];
    for &idx in &CL_ORDER[..hclen] {
        cl_lengths[idx] = reader.read_bits(3)? as u8;
    }
    let cl_table = HuffmanTable::from_lengths(&cl_lengths)?;
    let total = hlit + hdist;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let sym = cl_table.decode(reader)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let prev = *lengths
                    .last()
                    .ok_or(GzipError::InvalidDeflate("repeat with no previous"))?;
                let repeat = reader.read_bits(2)? as usize + 3;
                if lengths.len() + repeat > total {
                    return Err(GzipError::InvalidDeflate("code length repeat overflow"));
                }
                lengths.resize(lengths.len() + repeat, prev);
            }
            17 => {
                let repeat = reader.read_bits(3)? as usize + 3;
                if lengths.len() + repeat > total {
                    return Err(GzipError::InvalidDeflate("zero repeat overflow"));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            18 => {
                let repeat = reader.read_bits(7)? as usize + 11;
                if lengths.len() + repeat > total {
                    return Err(GzipError::InvalidDeflate("long zero repeat overflow"));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            _ => return Err(GzipError::InvalidDeflate("invalid code-length symbol")),
        }
    }
    let lit = HuffmanTable::from_lengths(&lengths[..hlit])?;
    let dist = HuffmanTable::from_lengths(&lengths[hlit..])?;
    Ok((lit, dist))
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn inflate_deflate(
    reader: &mut BitReader<'_>,
    out: &mut Vec<u8>,
    member_start: usize,
    max_output: usize,
) -> Result<(), GzipError> {
    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                // Stored (uncompressed) block.
                let len = reader.read_aligned_u16()? as usize;
                let nlen = reader.read_aligned_u16()? as usize;
                if (len ^ nlen) != 0xFFFF {
                    return Err(GzipError::InvalidDeflate(
                        "stored block length complement mismatch",
                    ));
                }
                if out.len().saturating_add(len) > max_output {
                    return Err(GzipError::OutputLimitExceeded);
                }
                reader.read_aligned_bytes(len, out)?;
            }
            1 | 2 => {
                let dynamic;
                let (lit_table, dist_table) = if btype == 1 {
                    let fixed = fixed_tables();
                    (&fixed.0, &fixed.1)
                } else {
                    dynamic = read_dynamic_tables(reader)?;
                    (&dynamic.0, &dynamic.1)
                };
                loop {
                    let sym = lit_table.decode(reader)?;
                    if sym < 256 {
                        if out.len() >= max_output {
                            return Err(GzipError::OutputLimitExceeded);
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else if sym <= 285 {
                        let li = (sym - 257) as usize;
                        let length =
                            usize::from(LEN_BASE[li]) + reader.read_bits(LEN_EXTRA[li])? as usize;
                        let dist_sym = dist_table.decode(reader)? as usize;
                        if dist_sym >= 30 {
                            return Err(GzipError::InvalidDeflate("invalid distance symbol"));
                        }
                        let dist = usize::from(DIST_BASE[dist_sym])
                            + reader.read_bits(DIST_EXTRA[dist_sym])? as usize;
                        let produced = out.len() - member_start;
                        if dist == 0 || dist > produced {
                            return Err(GzipError::InvalidDeflate("distance past start of output"));
                        }
                        if out.len().saturating_add(length) > max_output {
                            return Err(GzipError::OutputLimitExceeded);
                        }
                        let start = out.len() - dist;
                        if dist >= length {
                            out.extend_from_within(start..start + length);
                        } else if dist == 1 {
                            let byte = out[start];
                            out.resize(out.len() + length, byte);
                        } else {
                            // an overlapping match repeats its last `dist` bytes: whole periods
                            // are copied from `start`, the run doubling each time, so the bytes
                            // are the ones a byte-by-byte copy writes
                            let end = out.len() + length;
                            while out.len() < end {
                                let run = (out.len() - start).min(end - out.len());
                                out.extend_from_within(start..start + run);
                            }
                        }
                    } else {
                        return Err(GzipError::InvalidDeflate("invalid literal/length symbol"));
                    }
                }
            }
            _ => return Err(GzipError::InvalidDeflate("reserved block type 3")),
        }
        if bfinal == 1 {
            break;
        }
    }
    Ok(())
}

/// The CRC-32 tables for eight bytes at a time: `CRC_TABLES[0]` is the byte table, and
/// `CRC_TABLES[k][i]` is byte `i`'s CRC followed by `k` zero bytes.
static CRC_TABLES: [[u32; 256]; 8] = {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        tables[0][i] = c;
        i += 1;
    }
    let mut i = 0;
    while i < 256 {
        let mut k = 1;
        while k < 8 {
            let prev = tables[k - 1][i];
            tables[k][i] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            k += 1;
        }
        i += 1;
    }
    tables
};

/// Standard IEEE 802.3 CRC-32 (polynomial `0xEDB88320`), eight bytes at a time.
pub fn crc32(bytes: &[u8]) -> u32 {
    let t = &CRC_TABLES;
    let mut crc = 0xFFFF_FFFFu32;
    let (words, rest) = bytes.as_chunks::<8>();
    for w in words {
        let lo = crc ^ u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        let hi = u32::from_le_bytes([w[4], w[5], w[6], w[7]]);
        crc = t[7][(lo & 0xFF) as usize]
            ^ t[6][((lo >> 8) & 0xFF) as usize]
            ^ t[5][((lo >> 16) & 0xFF) as usize]
            ^ t[4][(lo >> 24) as usize]
            ^ t[3][(hi & 0xFF) as usize]
            ^ t[2][((hi >> 8) & 0xFF) as usize]
            ^ t[1][((hi >> 16) & 0xFF) as usize]
            ^ t[0][(hi >> 24) as usize];
    }
    for &b in rest {
        crc = t[0][((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

#[cfg(test)]
#[path = "gzip_reference.rs"]
mod reference;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Builds a valid RFC 1952 fixed-Huffman gzip stream encoding `1 + repeats_of_258 * 258`
    /// copies of `byte` (byte must be < 144 so it uses the 8-bit fixed-Huffman literal code).
    pub(crate) fn repeat_bomb(byte: u8, repeats_of_258: usize) -> Vec<u8> {
        assert!(byte < 144);
        let mut out = vec![0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 255];
        let mut bit_buf = 0u64;
        let mut bit_count = 0u32;
        let mut push_bits = |bits: u32, n: u32, dst: &mut Vec<u8>| {
            bit_buf |= u64::from(bits) << bit_count;
            bit_count += n;
            while bit_count >= 8 {
                dst.push((bit_buf & 0xFF) as u8);
                bit_buf >>= 8;
                bit_count -= 8;
            }
        };
        // BFINAL=1, BTYPE=01 (fixed Huffman)
        push_bits(1, 1, &mut out);
        push_bits(1, 2, &mut out);
        // Initial literal byte (8-bit fixed code: 0x30 + byte, MSB-first)
        push_bits(reverse_bits(0x30 + u32::from(byte), 8), 8, &mut out);
        // Repeat length-258 match (sym 285 -> 0xC5, 8 bits) at distance 1 (sym 0 -> 0, 5 bits)
        let match_258 = reverse_bits(0xC5, 8);
        for _ in 0..repeats_of_258 {
            push_bits(match_258, 8, &mut out);
            push_bits(0, 5, &mut out);
        }
        // End-of-block symbol 256 (7 zero bits)
        push_bits(0, 7, &mut out);
        if bit_count > 0 {
            out.push((bit_buf & 0xFF) as u8);
        }
        let total_len = 1 + repeats_of_258 * 258;
        let crc = crc32(&vec![byte; total_len]);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(total_len as u32).to_le_bytes());
        out
    }

    #[test]
    fn rejects_gzip_bomb_at_output_cap() {
        // Small stream decodes cleanly at its exact uncompressed length.
        let small = repeat_bomb(b'A', 4);
        let expected_len = 1 + 4 * 258;
        assert_eq!(
            gunzip_capped(&small, expected_len).unwrap(),
            vec![b'A'; expected_len]
        );
        assert_eq!(
            gunzip_capped(&small, expected_len - 1),
            Err(GzipError::OutputLimitExceeded)
        );

        // High-ratio bomb (~13 KiB compressed -> ~2 MiB uncompressed) rejected at 4 KiB cap.
        let bomb = repeat_bomb(b'A', 8_000);
        assert!(
            bomb.len() < 16 * 1024,
            "bomb should stay small on wire: {}",
            bomb.len()
        );
        assert_eq!(
            gunzip_capped(&bomb, 4096),
            Err(GzipError::OutputLimitExceeded)
        );
    }

    /// Wraps raw uncompressed bytes in a valid stored-block RFC 1952 gzip frame for unit testing.
    fn gzip_stored(data: &[u8]) -> Vec<u8> {
        let mut out = vec![0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 255];
        let mut off = 0;
        loop {
            let chunk = &data[off..data.len().min(off + 65535)];
            let last = off + chunk.len() == data.len();
            out.push(u8::from(last));
            let len = chunk.len() as u16;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(chunk);
            off += chunk.len();
            if last {
                break;
            }
        }
        out.extend_from_slice(&crc32(data).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out
    }

    #[test]
    fn decompresses_stored_fixed_dynamic_and_concatenated_gzip() {
        // Stored block
        let sample = b"hello barehttp pure rust!".repeat(3000);
        let gz = gzip_stored(&sample);
        assert_eq!(decompress(&gz, sample.len()).unwrap(), sample);
        assert_eq!(decompress(&gz, 100), Err(GzipError::OutputLimitExceeded));

        // Invalid magic with adversarial u32::MAX ISIZE fails immediately without over-allocating
        let mut junk = vec![0x00u8; 64];
        junk[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            decompress(&junk, 256 * 1024 * 1024),
            Err(GzipError::InvalidHeader)
        );

        // Real gzip (fixed Huffman from Python gzip.compress(b"{\"coin\":\"BTC\",\"px\":95000.5}" * 20))
        let real_gz: &[u8] = &[
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03, 0xab, 0x56, 0x4a, 0xce,
            0xcf, 0xcc, 0x53, 0xb2, 0x52, 0x72, 0x0a, 0x71, 0x56, 0xd2, 0x51, 0x2a, 0xa8, 0x50,
            0xb2, 0xb2, 0x34, 0x35, 0x30, 0x30, 0xd0, 0x33, 0xad, 0xad, 0x1e, 0x95, 0x1a, 0xd9,
            0x52, 0x00, 0x28, 0x3a, 0x5d, 0xa2, 0x1c, 0x02, 0x00, 0x00,
        ];
        let expected = br#"{"coin":"BTC","px":95000.5}"#.repeat(20);
        assert_eq!(decompress(real_gz, 4096).unwrap(), expected);

        // Concatenated members
        let mut concat = real_gz.to_vec();
        concat.extend_from_slice(&gzip_stored(b"-tail"));
        let mut expected_concat = expected.clone();
        expected_concat.extend_from_slice(b"-tail");
        assert_eq!(decompress(&concat, 4096).unwrap(), expected_concat);

        // Corrupted CRC rejected
        let mut bad = real_gz.to_vec();
        let last = bad.len() - 5;
        bad[last] ^= 1;
        assert_eq!(decompress(&bad, 4096), Err(GzipError::CrcMismatch));

        // Dynamic Huffman (BTYPE=2) generated by Python gzip.compress(..., compresslevel=9)
        let dynamic_gz: &[u8] = &[
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03, 0x8d, 0xd5, 0x4d, 0x6b,
            0x94, 0x41, 0x0c, 0x07, 0xf0, 0xef, 0xf2, 0x9c, 0x97, 0x90, 0x97, 0xc9, 0x24, 0xe9,
            0xd5, 0x93, 0x17, 0xfd, 0x00, 0x22, 0x65, 0xd5, 0x52, 0x85, 0xd6, 0xf6, 0x50, 0x44,
            0x10, 0xbf, 0xbb, 0xe9, 0x21, 0x29, 0x8b, 0xb0, 0x33, 0xcf, 0x79, 0xf3, 0xb2, 0x33,
            0x3f, 0xfe, 0xf3, 0xe9, 0xcf, 0xf1, 0xf5, 0xe9, 0xc7, 0xcf, 0xe3, 0xe6, 0x78, 0xf7,
            0xf1, 0xfd, 0x07, 0xc4, 0xe3, 0x74, 0x3c, 0xff, 0x3e, 0x6e, 0x08, 0x11, 0x88, 0x65,
            0x9c, 0x8e, 0x5f, 0x4f, 0x0f, 0xc7, 0x0d, 0x9e, 0x8e, 0x97, 0xf3, 0x7d, 0xfe, 0xe8,
            0xfc, 0xf0, 0xfc, 0xfd, 0x7c, 0xfc, 0x3d, 0x5d, 0x56, 0x51, 0x57, 0x39, 0x20, 0x8d,
            0xaa, 0x7a, 0x6d, 0xa0, 0x55, 0xf9, 0xe5, 0xee, 0xe5, 0x7c, 0x7b, 0x7f, 0x7e, 0x7c,
            0x3c, 0xdf, 0x7e, 0xbb, 0x7b, 0x78, 0xf9, 0xbf, 0x09, 0x57, 0x13, 0x52, 0x08, 0xd4,
            0x6a, 0xc2, 0x63, 0xc6, 0x62, 0xbc, 0x54, 0x25, 0x0b, 0x58, 0xcc, 0xaa, 0x14, 0x43,
            0xd9, 0x1f, 0x3f, 0xaa, 0x89, 0x10, 0x4c, 0xb7, 0x6a, 0x32, 0x42, 0x7c, 0x31, 0x5e,
            0xbb, 0x32, 0x40, 0xcd, 0xab, 0x72, 0x92, 0xf1, 0xfe, 0xf8, 0x59, 0x4d, 0x86, 0x41,
            0xfe, 0xe3, 0x6a, 0x62, 0x03, 0x6d, 0x31, 0xde, 0xaa, 0x52, 0x15, 0x64, 0x62, 0x55,
            0xfa, 0x1c, 0xb4, 0x3f, 0xde, 0xab, 0xc9, 0x14, 0x60, 0xa5, 0x6a, 0x12, 0x6e, 0x73,
            0x31, 0x3e, 0xaa, 0xd2, 0x08, 0x68, 0x70, 0xdf, 0x7d, 0x7e, 0xb8, 0x3d, 0x9f, 0xda,
            0x9d, 0x05, 0xa0, 0xc8, 0x85, 0xa0, 0xeb, 0x0b, 0x50, 0xe3, 0xf3, 0x09, 0xc1, 0x6f,
            0xf8, 0x44, 0x2d, 0xf6, 0x17, 0x68, 0x7d, 0x31, 0xc0, 0xa9, 0xf5, 0xd1, 0x70, 0x1a,
            0x8b, 0x05, 0x8a, 0x1f, 0x23, 0x83, 0x61, 0xf3, 0xa3, 0xbc, 0x0b, 0xdf, 0x5f, 0xa0,
            0xfc, 0x31, 0x21, 0x68, 0xb4, 0xbf, 0x44, 0xe4, 0xb2, 0x58, 0x40, 0xbb, 0xd4, 0x61,
            0x78, 0x03, 0x24, 0x57, 0xb2, 0xfd, 0x05, 0x4a, 0x20, 0xf3, 0x04, 0xb1, 0x16, 0x48,
            0x61, 0xca, 0x8b, 0x05, 0x8a, 0x60, 0xde, 0x16, 0xb0, 0x35, 0x41, 0xc6, 0xf0, 0xb9,
            0xbf, 0x40, 0x19, 0xe4, 0xc1, 0x40, 0xb3, 0x0d, 0x72, 0x7e, 0xb4, 0x58, 0xa0, 0x10,
            0xb2, 0x22, 0xa0, 0x36, 0xc2, 0x57, 0x3d, 0xba, 0xbd, 0x00, 0x63, 0x77, 0x31, 0x88,
            0x21, 0x17, 0x09, 0x74, 0x7d, 0x01, 0x2e, 0x84, 0x3c, 0x15, 0x5c, 0x1a, 0x21, 0x6b,
            0x8a, 0xdc, 0x5f, 0xa0, 0x10, 0xb2, 0x65, 0x90, 0xf1, 0x5b, 0x04, 0x1a, 0xe9, 0x22,
            0x03, 0xb9, 0x11, 0x7a, 0xc6, 0x17, 0x35, 0xc2, 0xc4, 0x13, 0xfb, 0x21, 0xc8, 0x8d,
            0xd0, 0x33, 0xca, 0xb0, 0x11, 0x72, 0x4c, 0x5e, 0xa4, 0x20, 0x37, 0xc2, 0x30, 0x90,
            0x68, 0x84, 0x82, 0x3e, 0xf7, 0x63, 0x90, 0x0b, 0xa1, 0xa0, 0x42, 0x2e, 0xd1, 0x5d,
            0x92, 0xd2, 0x22, 0x07, 0xb9, 0x10, 0x0a, 0x09, 0x90, 0x37, 0x42, 0xc9, 0x6f, 0x3f,
            0x08, 0xb9, 0x10, 0x0a, 0x13, 0xa0, 0x35, 0xc2, 0x84, 0x34, 0x17, 0x49, 0xc8, 0xd1,
            0xa5, 0x0e, 0x79, 0x60, 0x5d, 0xaa, 0x8e, 0xfb, 0x49, 0x28, 0x85, 0x50, 0x64, 0x82,
            0xab, 0x5c, 0x3c, 0x66, 0xd7, 0x17, 0x90, 0x42, 0x98, 0xfe, 0xc0, 0x46, 0x23, 0x14,
            0xe7, 0xb9, 0x9f, 0x84, 0x52, 0x08, 0x45, 0x19, 0xa6, 0x34, 0x42, 0x09, 0xc5, 0x45,
            0x12, 0x4a, 0x21, 0xcc, 0x67, 0x08, 0x94, 0x1b, 0x61, 0xbe, 0x61, 0xb2, 0x9f, 0x84,
            0x32, 0xba, 0x4b, 0xc6, 0x19, 0xbd, 0xbd, 0xc4, 0x99, 0x44, 0x8b, 0x24, 0x94, 0x42,
            0x28, 0x96, 0x19, 0x86, 0x8d, 0x70, 0xa4, 0x9f, 0xfd, 0x24, 0x94, 0x46, 0xe8, 0x03,
            0x28, 0x1a, 0x61, 0x9e, 0xe8, 0x58, 0x24, 0xa1, 0x34, 0xc2, 0x60, 0xc0, 0x68, 0x84,
            0xa9, 0xc7, 0xf6, 0x93, 0x50, 0x1a, 0x61, 0x04, 0x84, 0x37, 0xc2, 0xcc, 0x21, 0x5a,
            0x24, 0xa1, 0x14, 0xc2, 0x3c, 0x73, 0x70, 0x6b, 0x84, 0xaf, 0xcf, 0xd8, 0xb5, 0x24,
            0xfc, 0xfc, 0x0f, 0x7d, 0x15, 0xee, 0x27, 0x08, 0x0a, 0x00, 0x00,
        ];
        let decoded = decompress(dynamic_gz, 8192).unwrap();
        assert_eq!(decoded.len(), 2568);
        let parsed: Vec<serde_json::Value> = serde_json::from_slice(&decoded).unwrap();
        assert_eq!(parsed.len(), 40);
        assert_eq!(parsed[0]["coin"], "COIN00");
        assert_eq!(parsed[39]["coin"], "COIN39");
        assert_eq!(parsed[39]["tag"], "beta_gamma_delta");
    }

    #[test]
    fn dynamic_deflate_accepts_hdist_32() {
        // Minimal RFC 1951 dynamic block (BFINAL=1, BTYPE=2) with HLIT=257 (0), HDIST=32 (31),
        // HCLEN=4 (0). Code-length alphabet uses symbol 18 (repeat zero) and symbol 1 (length 1)
        // to give literal/EOB symbol 256 length 1 and all 32 distance symbols length 0 (unused).
        struct BitWriter {
            bytes: Vec<u8>,
            acc: u32,
            bits: u8,
        }
        impl BitWriter {
            fn push(&mut self, val: u32, n: u8) {
                self.acc |= val << self.bits;
                self.bits += n;
                while self.bits >= 8 {
                    self.bytes.push((self.acc & 0xff) as u8);
                    self.acc >>= 8;
                    self.bits -= 8;
                }
            }
            fn finish(mut self) -> Vec<u8> {
                if self.bits > 0 {
                    self.bytes.push((self.acc & 0xff) as u8);
                }
                self.bytes
            }
        }
        let mut w = BitWriter {
            bytes: Vec::new(),
            acc: 0,
            bits: 0,
        };
        w.push(1, 1); // BFINAL
        w.push(2, 2); // BTYPE = dynamic
        w.push(0, 5); // HLIT = 257
        w.push(31, 5); // HDIST = 32
        w.push(15, 4); // HCLEN = 19
        // CL_ORDER: [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]
        // Assign length 1 to symbol 18 (index 2) and length 1 to symbol 1 (index 17):
        // canonical codes: sym 1 -> 0 (1 bit), sym 18 -> 1 (1 bit).
        for idx in 0..19 {
            let len = if idx == 2 || idx == 17 { 1 } else { 0 };
            w.push(len, 3);
        }
        // Encode 256 zeros: 138 + 118 via sym 18 (code bit 1) + 7-bit extra (count - 11).
        w.push(1, 1);
        w.push(138 - 11, 7);
        w.push(1, 1);
        w.push(118 - 11, 7);
        // Symbol 256 (EOB) gets length 1 via sym 1 (code bit 0).
        w.push(0, 1);
        // 32 distance lengths, all zero via sym 18 (count 32).
        w.push(1, 1);
        w.push(32 - 11, 7);
        // Emit EOB symbol 256 (only code in literal tree -> 1 bit: 0).
        w.push(0, 1);
        let raw = w.finish();
        // Wrap in valid gzip frame for empty payload (CRC32=0, ISIZE=0).
        let mut gz = vec![0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0xff];
        gz.extend_from_slice(&raw);
        gz.extend_from_slice(&[0u8; 8]);
        assert_eq!(decompress(&gz, 64).unwrap(), Vec::<u8>::new());
    }

    // ---- differential vectors: Python 3's zlib 1.3 (testdata/gzip/gen_vectors.py) ---------------------

    const FIXTURE: &[u8] = include_bytes!("../testdata/gzip/sample_payload.json");

    /// The generator's byte stream (`lcg_bytes` in testdata/gzip/gen_vectors.py).
    fn lcg(n: usize, seed: u32) -> Vec<u8> {
        let mut x = seed;
        (0..n)
            .map(|_| {
                x = (x.wrapping_mul(1_103_515_245).wrapping_add(12_345)) & 0x7FFF_FFFF;
                (x >> 16) as u8
            })
            .collect()
    }

    /// Each vector's compressed bytes and the plain bytes Python compressed.
    fn vectors() -> Vec<(&'static str, &'static [u8], Vec<u8>)> {
        let runs = {
            let r = lcg(30_000, 7);
            let mut v = vec![b'a'; 300_000];
            v.extend(b"ab".repeat(20_000));
            v.extend(b"abc".repeat(10_000));
            v.push(b'x');
            v.extend(b"0123456789".repeat(3_000));
            v.extend(&r);
            v.extend(&r);
            v.extend(b"tail");
            v
        };
        let mut huffman_only = lcg(8_000, 3);
        huffman_only.extend(&FIXTURE[..16_000]);
        let members = [&b"first "[..], b"", b"second", &b" third".repeat(50)].concat();
        vec![
            (
                "stored",
                include_bytes!("../testdata/gzip/stored.gz"),
                lcg(70_000, 1),
            ),
            (
                "fixed",
                include_bytes!("../testdata/gzip/fixed.gz"),
                FIXTURE[..65_536].to_vec(),
            ),
            (
                "dynamic_fixture",
                include_bytes!("../testdata/gzip/dynamic_fixture.gz"),
                FIXTURE.to_vec(),
            ),
            ("runs", include_bytes!("../testdata/gzip/runs.gz"), runs),
            (
                "huffman_only",
                include_bytes!("../testdata/gzip/huffman_only.gz"),
                huffman_only,
            ),
            (
                "empty",
                include_bytes!("../testdata/gzip/empty.gz"),
                Vec::new(),
            ),
            (
                "members",
                include_bytes!("../testdata/gzip/members.gz"),
                members,
            ),
            (
                "header_flags",
                include_bytes!("../testdata/gzip/header_flags.gz"),
                FIXTURE[..4_096].to_vec(),
            ),
        ]
    }

    /// Every vector decodes to exactly the bytes Python compressed, at an output cap of exactly
    /// its length; one byte less is refused at the cap.
    #[test]
    fn decodes_every_python_vector_exactly_at_its_cap() {
        for (name, gz, plain) in vectors() {
            assert_eq!(
                decompress(gz, plain.len()).as_deref(),
                Ok(&plain[..]),
                "{name}"
            );
            assert_eq!(
                decompress(gz, usize::MAX).as_deref(),
                Ok(&plain[..]),
                "{name}"
            );
            if !plain.is_empty() {
                assert_eq!(
                    decompress(gz, plain.len() - 1),
                    Err(GzipError::OutputLimitExceeded),
                    "{name}"
                );
            }
        }
    }

    /// The damaged copies with a known answer: a bad CRC, a bad ISIZE, a trailer cut short, a
    /// stream cut inside its deflate data, no input, another magic, another method, a reserved
    /// flag, a reserved block type, and a stored block whose length and complement disagree.
    #[test]
    fn refuses_damaged_vectors_with_their_own_errors() {
        for (name, gz, plain) in vectors() {
            let damaged = |f: &dyn Fn(&mut Vec<u8>)| {
                let mut v = gz.to_vec();
                f(&mut v);
                decompress(&v, plain.len() + 1)
            };
            let n = gz.len();
            assert_eq!(
                damaged(&|v| v[n - 8] ^= 0x01),
                Err(GzipError::CrcMismatch),
                "{name}"
            );
            assert_eq!(
                damaged(&|v| v[n - 4] ^= 0x01),
                Err(GzipError::SizeMismatch),
                "{name}"
            );
            assert_eq!(
                damaged(&|v| v[n - 1] ^= 0x80),
                Err(GzipError::SizeMismatch),
                "{name}"
            );
            assert_eq!(
                damaged(&|v| v.truncate(n - 1)),
                Err(GzipError::Truncated),
                "{name}"
            );
            assert_eq!(
                damaged(&|v| v.truncate(n - 8)),
                Err(GzipError::Truncated),
                "{name}"
            );
            assert_eq!(
                damaged(&|v| v[0] = 0x1E),
                Err(GzipError::InvalidHeader),
                "{name}"
            );
            assert_eq!(
                damaged(&|v| v[2] = 7),
                Err(GzipError::UnsupportedMethod),
                "{name}"
            );
            assert_eq!(
                damaged(&|v| v[3] |= 0x20),
                Err(GzipError::InvalidHeader),
                "{name}"
            );
        }
        assert_eq!(decompress(&[], 10), Err(GzipError::Truncated));
        // a member cut inside its deflate data runs out of bits
        let (_, gz, plain) = vectors().swap_remove(2);
        assert_eq!(
            decompress(&gz[..gz.len() / 2], plain.len()),
            Err(GzipError::Truncated)
        );
        // BFINAL=1, BTYPE=3
        let mut reserved = vec![0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 255, 0b111];
        reserved.extend_from_slice(&[0; 8]);
        assert_eq!(
            decompress(&reserved, 10),
            Err(GzipError::InvalidDeflate("reserved block type 3"))
        );
        // a stored block of length 5 whose complement says 4
        let mut stored = vec![0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 255, 1, 5, 0, 0xFB, 0xFF];
        stored.extend_from_slice(b"hello");
        stored.extend_from_slice(&[0; 8]);
        assert_eq!(
            decompress(&stored, 10),
            Err(GzipError::InvalidDeflate(
                "stored block length complement mismatch"
            ))
        );
        // a match reaching back past the start of its member's output
        let mut back = vec![0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 255];
        // BFINAL=1, BTYPE=01, then length symbol 257 (7 bits 0000001) and distance symbol 0
        back.extend_from_slice(&[0x03, 0x02, 0]);
        back.extend_from_slice(&[0; 8]);
        assert_eq!(
            decompress(&back, 10),
            Err(GzipError::InvalidDeflate("distance past start of output"))
        );
    }

    /// Thousands of damaged copies (cut at a stride through each vector, at every length for the
    /// smallest; one bit flipped at a stride through each; every output cap near the length)
    /// decode exactly as the reference decoder does: the same bytes, or the same error.
    #[test]
    fn matches_the_reference_decoder_on_damaged_copies() {
        let mut checked = 0usize;
        for (name, gz, plain) in vectors() {
            let cap = plain.len() + 64;
            let same = |input: &[u8], cap: usize| {
                assert_eq!(
                    decompress(input, cap),
                    super::reference::decompress(input, cap),
                    "{name}"
                );
            };
            let small = gz.len() <= 12 * 1024;
            let stride = if small {
                (gz.len() / 1_500).max(1)
            } else {
                gz.len() / 100
            };
            for cut in (0..gz.len()).step_by(stride) {
                same(&gz[..cut], cap);
                checked += 1;
            }
            let stride = if small {
                (gz.len() / 1_000).max(1)
            } else {
                gz.len() / 100
            };
            for (i, at) in (0..gz.len()).step_by(stride).enumerate() {
                let mut v = gz.to_vec();
                v[at] ^= 1 << (i % 8);
                same(&v, cap);
                checked += 1;
            }
            for less in 0..64.min(plain.len()) {
                same(gz, plain.len() - less);
                checked += 1;
            }
        }
        assert!(checked > 5_000, "{checked}");
    }
    /// The eight-at-a-time CRC-32 is the byte-at-a-time one: the check value, every length up to
    /// three words and an offset, and the vectors' plain bytes.
    #[test]
    fn crc32_matches_the_byte_at_a_time_reference() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
        let bytes = lcg(4_096, 11);
        for len in 0..=24 {
            for at in 0..3 {
                let s = &bytes[at..at + len];
                assert_eq!(crc32(s), super::reference::crc32(s), "{len} at {at}");
            }
        }
        for (name, _, plain) in vectors() {
            assert_eq!(crc32(&plain), super::reference::crc32(&plain), "{name}");
        }
    }

    /// Decode speed on the real-shaped vectors (`--ignored`, best of five, MiB of output a
    /// second): the decoder beside the reference it replaced, the same bytes through both.
    #[test]
    #[ignore = "measurement: run with --ignored --nocapture, ideally --release"]
    fn perf_inflate_real_shaped_bodies() {
        for (name, gz, plain) in vectors() {
            if plain.len() < 100_000 {
                continue;
            }
            let rounds = (32 * 1024 * 1024 / plain.len()).max(1);
            let time = |f: &dyn Fn() -> Vec<u8>| {
                (0..5)
                    .map(|_| {
                        let started = std::time::Instant::now();
                        for _ in 0..rounds {
                            assert_eq!(f().len(), plain.len());
                        }
                        started.elapsed()
                    })
                    .min()
                    .unwrap()
            };
            let mib = (plain.len() * rounds) as f64 / (1024.0 * 1024.0);
            let new = time(&|| decompress(gz, usize::MAX).unwrap());
            let old = time(&|| super::reference::decompress(gz, usize::MAX).unwrap());
            eprintln!(
                "transport-measure: inflate {name}: {:.0} MiB/s (reference {:.0} MiB/s)",
                mib / new.as_secs_f64(),
                mib / old.as_secs_f64()
            );
        }
    }
}
