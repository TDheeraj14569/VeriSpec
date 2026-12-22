"""Bounded pure-Python GGUF header and metadata reader for offline verification."""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Any, BinaryIO

GGUF_MAGIC = b"GGUF"
_MAX_STRING_BYTES = 1_048_576
_MAX_ARRAY_SKIP = 10_000_000
_MAX_KV_SCAN = 256
_MAX_ARRAY_DEPTH = 8

# GGUF value types per upstream ggml GGUF v2/v3 specification.
_SCALAR_STRUCT = {
    0: "<B",   # UINT8
    1: "<b",   # INT8
    2: "<H",   # UINT16
    3: "<h",   # INT16
    4: "<I",   # UINT32
    5: "<i",   # INT32
    6: "<f",   # FLOAT32
    7: "<?",   # BOOL
    10: "<Q",  # UINT64
    11: "<q",  # INT64
    12: "<d",  # FLOAT64
}


def _read_exact(stream: BinaryIO, count: int) -> bytes:
    data = stream.read(count)
    if len(data) != count:
        raise ValueError("Truncated GGUF header.")
    return data


def _skip_exact(stream: BinaryIO, count: int, file_size: int) -> None:
    if count < 0:
        raise ValueError("Invalid negative GGUF skip offset.")
    pos = stream.tell()
    if pos + count > file_size:
        raise ValueError("Truncated GGUF metadata payload.")
    stream.seek(pos + count, 0)


def _read_str(stream: BinaryIO, *, file_size: int, capture: bool = True) -> str | None:
    (length,) = struct.unpack("<Q", _read_exact(stream, 8))
    if length > _MAX_STRING_BYTES:
        raise ValueError("GGUF metadata string exceeds bounded header limit.")
    if not capture:
        _skip_exact(stream, length, file_size)
        return None
    return _read_exact(stream, length).decode("utf-8", errors="replace")


def _skip_or_read_value(
    stream: BinaryIO, value_type: int, *, file_size: int, capture: bool, depth: int = 0
) -> Any:
    if depth > _MAX_ARRAY_DEPTH:
        raise ValueError("GGUF metadata nested array depth exceeds safe bound.")
    if value_type in _SCALAR_STRUCT:
        fmt = _SCALAR_STRUCT[value_type]
        raw = _read_exact(stream, struct.calcsize(fmt))
        return struct.unpack(fmt, raw)[0] if capture else None
    if value_type == 8:  # STRING
        return _read_str(stream, file_size=file_size, capture=capture)
    if value_type == 9:  # ARRAY
        elem_type, count = struct.unpack("<IQ", _read_exact(stream, 12))
        if count > _MAX_ARRAY_SKIP:
            raise ValueError("GGUF metadata array exceeds safe scan cap.")
        if elem_type in _SCALAR_STRUCT:
            byte_len = count * struct.calcsize(_SCALAR_STRUCT[elem_type])
            if byte_len > _MAX_STRING_BYTES * 64:
                raise ValueError("GGUF metadata array byte span exceeds safe scan cap.")
            _skip_exact(stream, byte_len, file_size)
            return f"<array:{count}>"
        if elem_type == 8:
            # Skip large tokenizer vocab arrays without storing millions of tokens in memory.
            for _ in range(count):
                _read_str(stream, file_size=file_size, capture=False)
            return f"<string_array:{count}>"
        for _ in range(count):
            _skip_or_read_value(stream, elem_type, file_size=file_size, capture=False, depth=depth + 1)
        return f"<array:{count}>"
    raise ValueError(f"Unsupported GGUF metadata type id: {value_type}")


def inspect_gguf_file(path: str | Path) -> dict[str, Any]:
    """Read GGUF version, tensor count, architecture, tokenizer, and context length."""
    target = Path(path)
    if not target.is_file():
        return {"compatible": False, "reason": "Model file does not exist.", "path": str(target)}
    try:
        file_size = target.stat().st_size
        with target.open("rb") as stream:
            magic = stream.read(4)
            if magic != GGUF_MAGIC:
                return {"compatible": False, "reason": "File does not begin with GGUF magic bytes.",
                        "path": str(target), "size_bytes": file_size}
            version, tensor_count, kv_count = struct.unpack("<IQQ", _read_exact(stream, 20))
            if version not in {2, 3}:
                return {"compatible": False, "reason": f"Unsupported GGUF format version {version}; expected v2 or v3.",
                        "path": str(target), "version": version, "size_bytes": file_size}
            metadata: dict[str, Any] = {}
            wanted_prefixes = ("general.", "tokenizer.ggml.model", "tokenizer.ggml.pre")
            inspected_kv = min(kv_count, _MAX_KV_SCAN)
            scan_complete = kv_count <= _MAX_KV_SCAN
            for _ in range(inspected_kv):
                key = _read_str(stream, file_size=file_size, capture=True) or ""
                (value_type,) = struct.unpack("<I", _read_exact(stream, 4))
                want = key.startswith(wanted_prefixes) or key.endswith(
                    (".context_length", ".embedding_length", ".block_count", ".head_count")
                )
                value = _skip_or_read_value(stream, value_type, file_size=file_size, capture=want)
                if want:
                    metadata[key] = value
        architecture = metadata.get("general.architecture")
        context_length = metadata.get(f"{architecture}.context_length") if architecture else None
        tokenizer_model = metadata.get("tokenizer.ggml.model")
        missing_meta = [
            key
            for key, val in (
                ("general.architecture", architecture),
                ("tokenizer.ggml.model", tokenizer_model),
                (f"{architecture or '<arch>'}.context_length", context_length),
            )
            if val is None
        ]
        if not scan_complete:
            return {
                "compatible": False,
                "format_valid": True,
                "metadata_complete": False,
                "inference_ready": False,
                "metadata_status": "INSUFFICIENT_METADATA",
                "missing_metadata": missing_meta,
                "reason": (
                    f"GGUF file contains {kv_count} metadata pairs, exceeding the bounded scan limit "
                    f"of {_MAX_KV_SCAN}; metadata scan is incomplete."
                ),
                "path": str(target),
                "size_bytes": file_size,
                "gguf_version": version,
                "tensor_count": tensor_count,
                "kv_count": kv_count,
                "inspected_kv_count": inspected_kv,
                "metadata_scan_complete": False,
                "architecture": architecture,
                "model_name": metadata.get("general.name"),
                "license": metadata.get("general.license"),
            }
        return {
            "compatible": True,
            "format_valid": True,
            "metadata_complete": not bool(missing_meta),
            "inference_ready": bool(
                not missing_meta
                and isinstance(architecture, str)
                and bool(architecture.strip())
                and isinstance(tokenizer_model, str)
                and bool(tokenizer_model.strip())
                and isinstance(context_length, int)
                and context_length > 0
            ),
            "metadata_status": "INSUFFICIENT_METADATA" if missing_meta else "COMPLETE",
            "missing_metadata": missing_meta,
            "path": str(target),
            "size_bytes": file_size,
            "gguf_version": version,
            "tensor_count": tensor_count,
            "kv_count": kv_count,
            "inspected_kv_count": inspected_kv,
            "metadata_scan_complete": True,
            "architecture": architecture,
            "model_name": metadata.get("general.name"),
            "license": metadata.get("general.license"),
            "file_type": metadata.get("general.file_type"),
            "quantization_version": metadata.get("general.quantization_version"),
            "tokenizer_model": tokenizer_model,
            "tokenizer_pre": metadata.get("tokenizer.ggml.pre"),
            "trained_context_length": context_length,
            "metadata": metadata,
        }
    except (OSError, ValueError, struct.error) as exc:
        return {"compatible": False, "format_valid": False, "metadata_complete": False, "inference_ready": False,
                "reason": f"Invalid or unreadable GGUF file ({exc}).", "path": str(target)}
