//! Independent reference RFC 1952 / RFC 1951 gzip decoder used by differential tests and
//! fuzzing: differential checks hold `gzip.rs` to this decoder byte-for-byte and error-for-error
//! across every vector, damaged copy, and fuzzed input.
#![allow(dead_code)]

use super::GzipError;

/// Decodes a complete RFC 1952 gzip payload (including concatenated members) with an upper bound on
/// total decompressed bytes.
pub fn decompress(input: &[u8], max_output: usize) -> Result<Vec<u8>, GzipError> {
    let mut out = Vec::new();
    let mut pos = 0;
    if input.is_empty() {
        return Err(GzipError::Truncated);
    }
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

fn fixed_tables() -> (HuffmanTable, HuffmanTable) {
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
                let (lit_table, dist_table) = if btype == 1 {
                    fixed_tables()
                } else {
                    read_dynamic_tables(reader)?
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
                        out.reserve(length);
                        for i in 0..length {
                            let b = out[start + i];
                            out.push(b);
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

/// Standard IEEE 802.3 CRC-32 (polynomial `0xEDB88320`).
pub fn crc32(bytes: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0u32; 256];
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
            table[i] = c;
            i += 1;
        }
        table
    };
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc = TABLE[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}
