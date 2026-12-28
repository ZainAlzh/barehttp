#!/usr/bin/env python3
"""Generates deterministic RFC 1952 / RFC 1951 differential gzip vectors using Python's zlib."""
import gzip
import json
from pathlib import Path
import struct
import zlib

OUT = Path(__file__).resolve().parent


def lcg_bytes(n: int, seed: int) -> bytes:
    x = seed
    out = bytearray(n)
    for i in range(n):
        x = (x * 1_103_515_245 + 12_345) & 0x7FFF_FFFF
        out[i] = (x >> 16) & 0xFF
    return bytes(out)


def make_sample_payload() -> bytes:
    """Deterministic ~120 KiB structured JSON corpus exercising realistic text/number entropy."""
    records = []
    for i in range(900):
        records.append(
            {
                "id": f"rec-{i:04d}",
                "region": ["us-east", "eu-west", "ap-south", "us-west"][i % 4],
                "latency_ms": round(1.25 + (i * 17 % 97) * 0.13, 3),
                "ok": (i % 19) != 0,
                "tags": [f"svc-{i % 11}", f"tier-{i % 3}", "http11", "rustls"],
                "payload": f"sample-entry-{i:04d}-" + ("alpha" if i % 2 == 0 else "bravo"),
            }
        )
    return json.dumps({"version": 1, "records": records}, separators=(",", ":")).encode("utf-8")


def compress_gzip(data: bytes, level: int = 6, strategy: int = zlib.Z_DEFAULT_STRATEGY) -> bytes:
    co = zlib.compressobj(level=level, method=zlib.DEFLATED, wbits=16 + zlib.MAX_WBITS, strategy=strategy)
    return co.compress(data) + co.flush()


def main() -> None:
    fixture = make_sample_payload()
    assert len(fixture) >= 65_536
    (OUT / "sample_payload.json").write_bytes(fixture)

    # 1. Stored (level 0)
    (OUT / "stored.gz").write_bytes(compress_gzip(lcg_bytes(70_000, 1), level=0))

    # 2. Fixed Huffman (Z_FIXED)
    (OUT / "fixed.gz").write_bytes(
        compress_gzip(fixture[:65_536], level=6, strategy=zlib.Z_FIXED)
    )

    # 3. Dynamic Huffman on realistic structured JSON
    (OUT / "dynamic_fixture.gz").write_bytes(compress_gzip(fixture, level=9))

    # 4. Long overlapping back-reference runs (distance 1, 2, 3, 10, >30k)
    r = lcg_bytes(30_000, 7)
    runs = b"".join(
        [
            b"a" * 300_000,
            b"ab" * 20_000,
            b"abc" * 10_000,
            b"x",
            b"0123456789" * 3_000,
            r,
            r,
            b"tail",
        ]
    )
    (OUT / "runs.gz").write_bytes(compress_gzip(runs, level=9))

    # 5. Huffman-only (no LZ77 matches)
    huffman_only = lcg_bytes(8_000, 3) + fixture[:16_000]
    (OUT / "huffman_only.gz").write_bytes(
        compress_gzip(huffman_only, level=6, strategy=zlib.Z_HUFFMAN_ONLY)
    )

    # 6. Empty payload
    (OUT / "empty.gz").write_bytes(gzip.compress(b"", mtime=0))

    # 7. Concatenated gzip members (including empty middle member)
    members_gz = b"".join(
        [
            gzip.compress(b"first ", mtime=0),
            gzip.compress(b"", mtime=0),
            gzip.compress(b"second", mtime=0),
            gzip.compress(b" third" * 50, mtime=0),
        ]
    )
    (OUT / "members.gz").write_bytes(members_gz)

    # 8. Header flags: FHCRC + FEXTRA + FNAME + FCOMMENT
    plain = fixture[:4_096]
    co = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-zlib.MAX_WBITS)
    deflate_body = co.compress(plain) + co.flush()
    flags = 0x02 | 0x04 | 0x08 | 0x10
    extra = b"BH\x04\x00test"
    hdr = bytearray(struct.pack("<BBBBLBB", 0x1F, 0x8B, 8, flags, 0, 0, 3))
    hdr.extend(struct.pack("<H", len(extra)))
    hdr.extend(extra)
    hdr.extend(b"sample.json\x00")
    hdr.extend(b"barehttp header flags vector\x00")
    hcrc = zlib.crc32(hdr) & 0xFFFF
    hdr.extend(struct.pack("<H", hcrc))
    trailer = struct.pack("<II", zlib.crc32(plain) & 0xFFFFFFFF, len(plain) & 0xFFFFFFFF)
    (OUT / "header_flags.gz").write_bytes(bytes(hdr) + deflate_body + trailer)


if __name__ == "__main__":
    main()
