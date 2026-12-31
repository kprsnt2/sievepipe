#!/usr/bin/env python3
"""Export Model2Vec potion-base-2M raw safetensors + tokenizer into a compact pure-stdlib int8 binary.

Format (little-endian, magic b"SPV1"):
  - 4 bytes:  magic b"SPV1"
  - 4 bytes:  uint32 vocab_size (29528)
  - 4 bytes:  uint32 dim (64)
  - 4 bytes:  uint32 special_count (ids < special_count skipped on encode; 5 for PAD/UNK/CLS/SEP/MASK)
  - 4 bytes:  uint32 vocab_bytes_len
  - N bytes:  UTF-8 newline-delimited tokens in id order (vocab[id])
  - V*4 bytes: float32 per-row symmetric quantization scales
  - V*D bytes: int8 quantized weights (signed byte, -127..127)

Zero third-party dependencies (pure Python stdlib: array, json, math, struct, pathlib).
"""

from __future__ import annotations

import argparse
import array
import hashlib
import json
import math
import struct
from pathlib import Path

MAGIC = b"SPV1"


def export_int8(src_dir: Path, out_path: Path) -> dict[str, object]:
    st_bytes = (src_dir / "model.safetensors").read_bytes()
    hlen = struct.unpack("<Q", st_bytes[:8])[0]
    header = json.loads(st_bytes[8 : 8 + hlen].decode("utf-8"))
    meta = header["embeddings"]
    if meta["dtype"] != "F32":
        raise ValueError(f"Expected F32 embeddings, got {meta['dtype']}")
    vocab_size, dim = meta["shape"]
    off_s, off_e = meta["data_offsets"]
    raw_f32 = st_bytes[8 + hlen + off_s : 8 + hlen + off_e]

    weights_f = array.array("f")
    weights_f.frombytes(raw_f32)
    if len(weights_f) != vocab_size * dim:
        raise ValueError(f"Shape mismatch: {len(weights_f)} != {vocab_size * dim}")

    tok_json = json.loads((src_dir / "tokenizer.json").read_text(encoding="utf-8"))
    vocab_map: dict[str, int] = tok_json["model"]["vocab"]
    if len(vocab_map) != vocab_size:
        raise ValueError(f"Vocab size mismatch: {len(vocab_map)} != {vocab_size}")
    tokens = [""] * vocab_size
    for tok, idx in vocab_map.items():
        if "\n" in tok or "\r" in tok:
            raise ValueError(f"Unexpected newline in token {idx}: {tok!r}")
        tokens[idx] = tok

    added = tok_json.get("added_tokens") or []
    special_ids = [int(a["id"]) for a in added if a.get("special")]
    special_count = (max(special_ids) + 1) if special_ids else 0

    scales = array.array("f", [0.0]) * vocab_size
    q_weights = array.array("b", [0]) * (vocab_size * dim)

    cos_errs: list[float] = []
    for i in range(vocab_size):
        base = i * dim
        max_abs = 0.0
        for j in range(dim):
            a = abs(weights_f[base + j])
            if a > max_abs:
                max_abs = a
        if max_abs == 0.0:
            scales[i] = 0.0
            continue
        sc = max_abs / 127.0
        inv_sc = 1.0 / sc
        scales[i] = sc
        for j in range(dim):
            v = int(round(weights_f[base + j] * inv_sc))
            if v > 127:
                v = 127
            elif v < -127:
                v = -127
            q_weights[base + j] = v

        # Spot-check cosine fidelity every 100 rows
        if i >= special_count and i % 100 == 0:
            dot = 0.0
            n1 = 0.0
            n2 = 0.0
            for j in range(dim):
                orig = weights_f[base + j]
                deq = q_weights[base + j] * sc
                dot += orig * deq
                n1 += orig * orig
                n2 += deq * deq
            if n1 > 0.0 and n2 > 0.0:
                cos_errs.append(dot / math.sqrt(n1 * n2))

    vocab_blob = "\n".join(tokens).encode("utf-8")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("wb") as f:
        f.write(MAGIC)
        f.write(struct.pack("<IIII", vocab_size, dim, special_count, len(vocab_blob)))
        f.write(vocab_blob)
        f.write(scales.tobytes())
        f.write(q_weights.tobytes())

    out_bytes = out_path.stat().st_size
    sha256 = hashlib.sha256(out_path.read_bytes()).hexdigest()
    cos_errs.sort()
    stats = {
        "source_model": "minishlab/potion-base-2M",
        "source_safetensors_bytes": (src_dir / "model.safetensors").stat().st_size,
        "source_tokenizer_bytes": (src_dir / "tokenizer.json").stat().st_size,
        "output_asset": str(out_path.name),
        "output_bytes": out_bytes,
        "output_mb": round(out_bytes / (1024 * 1024), 3),
        "compression_ratio_vs_raw": round(
            ((src_dir / "model.safetensors").stat().st_size + (src_dir / "tokenizer.json").stat().st_size) / out_bytes,
            2,
        ),
        "vocab_size": vocab_size,
        "dim": dim,
        "special_count": special_count,
        "quant_cosine_mean": round(sum(cos_errs) / len(cos_errs), 6),
        "quant_cosine_min": round(cos_errs[0], 6),
        "quant_cosine_p5": round(cos_errs[int(len(cos_errs) * 0.05)], 6),
        "sha256": sha256,
    }
    (out_path.parent / "potion2m_int8.meta.json").write_text(
        json.dumps(stats, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return stats


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", type=Path, required=True, help="Dir containing model.safetensors and tokenizer.json")
    ap.add_argument("--out", type=Path, required=True, help="Output .bin path")
    args = ap.parse_args()
    stats = export_int8(args.src, args.out)
    print(json.dumps(stats, indent=2))


if __name__ == "__main__":
    main()
