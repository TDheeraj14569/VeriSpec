"""Bounded pure-Python GGUF header and metadata reader for offline verification."""
from __future__ import annotations

import codecs
import math
import re
import struct
from pathlib import Path
from typing import Any, BinaryIO, Literal

GGUF_MAGIC = b"GGUF"
_MAX_STRING_BYTES = 1_048_576
_MAX_KEY_BYTES = 65_535
_MAX_TENSOR_NAME_BYTES = 64
_MAX_ARRAY_SKIP = 10_000_000
_MAX_KV_SCAN = 256
_MAX_TENSOR_SCAN = 32_768
_MAX_ARRAY_DEPTH = 8
_META_KEY_RE = re.compile(r"^[a-z0-9_]+(?:\.[a-z0-9_]+)*$")
_ARCH_RE = re.compile(r"^[a-z0-9]+$")
_UNQUANTIZED_TYPES = frozenset({0, 1, 24, 25, 26, 27, 28, 30})
_ARCH_REQUIRED_FIELDS: dict[str, tuple[tuple[str, str], ...]] = {
    "llama": (
        ("context_length", "pos_int"),
        ("embedding_length", "pos_int"),
        ("block_count", "pos_int"),
        ("feed_forward_length", "pos_int"),
        ("rope.dimension_count", "pos_int"),
        ("attention.head_count", "pos_int"),
        ("attention.layer_norm_rms_epsilon", "pos_float"),
    ),
    "qwen2": (
        ("context_length", "pos_int"),
        ("embedding_length", "pos_int"),
        ("block_count", "pos_int"),
        ("feed_forward_length", "pos_int"),
        ("attention.head_count", "pos_int"),
        ("attention.layer_norm_rms_epsilon", "pos_float"),
    ),
    "qwen3": (
        ("context_length", "pos_int"),
        ("embedding_length", "pos_int"),
        ("block_count", "pos_int"),
        ("feed_forward_length", "pos_int"),
        ("attention.head_count", "pos_int"),
        ("attention.layer_norm_rms_epsilon", "pos_float"),
    ),
    "mistral": (
        ("context_length", "pos_int"),
        ("embedding_length", "pos_int"),
        ("block_count", "pos_int"),
        ("feed_forward_length", "pos_int"),
        ("attention.head_count", "pos_int"),
        ("attention.layer_norm_rms_epsilon", "pos_float"),
    ),
    "gemma": (
        ("context_length", "pos_int"),
        ("embedding_length", "pos_int"),
        ("block_count", "pos_int"),
        ("feed_forward_length", "pos_int"),
        ("attention.head_count", "pos_int"),
        ("attention.layer_norm_rms_epsilon", "pos_float"),
    ),
    "gemma2": (
        ("context_length", "pos_int"),
        ("embedding_length", "pos_int"),
        ("block_count", "pos_int"),
        ("feed_forward_length", "pos_int"),
        ("attention.head_count", "pos_int"),
        ("attention.layer_norm_rms_epsilon", "pos_float"),
    ),
    "phi3": (
        ("context_length", "pos_int"),
        ("embedding_length", "pos_int"),
        ("block_count", "pos_int"),
        ("feed_forward_length", "pos_int"),
        ("attention.head_count", "pos_int"),
        ("attention.layer_norm_rms_epsilon", "pos_float"),
    ),
}

# Block size and byte size per block for upstream ggml tensor types (ggml-common.h).
_GGML_TYPE_SPECS: dict[int, tuple[int, int]] = {
    0: (1, 4),      # F32
    1: (1, 2),      # F16
    2: (32, 18),    # Q4_0
    3: (32, 20),    # Q4_1
    6: (32, 22),    # Q5_0
    7: (32, 24),    # Q5_1
    8: (32, 34),    # Q8_0
    9: (32, 36),    # Q8_1
    10: (256, 84),  # Q2_K
    11: (256, 110), # Q3_K
    12: (256, 144), # Q4_K
    13: (256, 176), # Q5_K
    14: (256, 210), # Q6_K
    15: (256, 292), # Q8_K
    16: (256, 66),  # IQ2_XXS
    17: (256, 74),  # IQ2_XS
    18: (256, 98),  # IQ3_XXS
    19: (256, 50),  # IQ1_S
    20: (32, 18),   # IQ4_NL
    21: (256, 110), # IQ3_S
    22: (256, 82),  # IQ2_S
    23: (256, 136), # IQ4_XS
    24: (1, 1),     # I8
    25: (1, 2),     # I16
    26: (1, 4),     # I32
    27: (1, 8),     # I64
    28: (1, 8),     # F64
    29: (256, 56),  # IQ1_M
    30: (1, 2),     # BF16
    34: (256, 54),  # TQ1_0
    35: (256, 66),  # TQ2_0
    39: (32, 17),   # MXFP4
}

# GGUF value types per upstream ggml GGUF v2/v3 specification.
# Supported GGML tensor block specs above cover F32..MXFP4; newer upstream quant types fail closed as UNSUPPORTED_TENSOR_TYPE.
_SCALAR_STRUCT = {
    0: "B",   # UINT8
    1: "b",   # INT8
    2: "H",   # UINT16
    3: "h",   # INT16
    4: "I",   # UINT32
    5: "i",   # INT32
    6: "f",   # FLOAT32
    10: "Q",  # UINT64
    11: "q",  # INT64
    12: "d",  # FLOAT64
}
_BOOL_TYPE_ID = 7
_STRING_TYPE_ID = 8
_ARRAY_TYPE_ID = 9


def _read_exact(stream: BinaryIO, count: int) -> bytes:
    data = stream.read(count)
    if len(data) != count:
        raise ValueError("Truncated GGUF header.")
    return data


def _read_strict_bool(stream: BinaryIO) -> bool:
    b = _read_exact(stream, 1)[0]
    if b not in (0, 1):
        raise ValueError(f"Invalid GGUF BOOL byte 0x{b:02x}; expected 0x00 or 0x01.")
    return b == 1


def _validate_bool_array_bytes(stream: BinaryIO, count: int, file_size: int) -> None:
    if count < 0:
        raise ValueError("Invalid negative GGUF array length.")
    pos = stream.tell()
    if pos + count > file_size:
        raise ValueError("Truncated GGUF BOOL array payload.")
    remaining = count
    while remaining > 0:
        chunk = _read_exact(stream, min(remaining, 65_536))
        if any(b not in (0, 1) for b in chunk):
            raise ValueError("Invalid non-boolean byte (outside 0x00/0x01) in GGUF BOOL array.")
        remaining -= len(chunk)


def _skip_exact(stream: BinaryIO, count: int, file_size: int) -> None:
    if count < 0:
        raise ValueError("Invalid negative GGUF skip offset.")
    pos = stream.tell()
    if pos + count > file_size:
        raise ValueError("Truncated GGUF metadata payload.")
    stream.seek(pos + count, 0)


def _read_str(stream: BinaryIO, *, file_size: int, capture: bool = True, endian: Literal["<", ">"] = "<") -> str | None:
    (length,) = struct.unpack(f"{endian}Q", _read_exact(stream, 8))
    if length > _MAX_STRING_BYTES:
        raise ValueError("GGUF metadata string exceeds bounded header limit.")
    pos = stream.tell()
    if pos + length > file_size:
        raise ValueError("Truncated GGUF metadata string payload.")
    if not capture:
        decoder = codecs.getincrementaldecoder("utf-8")(errors="strict")
        remaining = length
        try:
            if remaining == 0:
                decoder.decode(b"", final=True)
            while remaining > 0:
                chunk = _read_exact(stream, min(remaining, 65_536))
                remaining -= len(chunk)
                decoder.decode(chunk, final=(remaining == 0))
        except UnicodeDecodeError as exc:
            raise ValueError("Invalid UTF-8 string in GGUF metadata.") from exc
        return None
    try:
        return _read_exact(stream, length).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Invalid UTF-8 string in GGUF metadata.") from exc


def _skip_or_read_value(
    stream: BinaryIO,
    value_type: int,
    *,
    file_size: int,
    capture: bool,
    depth: int = 0,
    endian: Literal["<", ">"] = "<",
) -> Any:
    if depth > _MAX_ARRAY_DEPTH:
        raise ValueError("GGUF metadata nested array depth exceeds safe bound.")
    if value_type == _BOOL_TYPE_ID:
        val_b = _read_strict_bool(stream)
        return val_b if capture else None
    if value_type in _SCALAR_STRUCT:
        fmt = f"{endian}{_SCALAR_STRUCT[value_type]}"
        raw = _read_exact(stream, struct.calcsize(fmt))
        return struct.unpack(fmt, raw)[0] if capture else None
    if value_type == _STRING_TYPE_ID:
        return _read_str(stream, file_size=file_size, capture=capture, endian=endian)
    if value_type == _ARRAY_TYPE_ID:
        elem_type, count = struct.unpack(f"{endian}IQ", _read_exact(stream, 12))
        if count > _MAX_ARRAY_SKIP:
            raise ValueError("GGUF metadata array exceeds safe scan cap.")
        if elem_type == _BOOL_TYPE_ID:
            if count > _MAX_STRING_BYTES * 64:
                raise ValueError("GGUF metadata BOOL array span exceeds safe scan cap.")
            _validate_bool_array_bytes(stream, count, file_size)
            return f"<array:{count}>"
        if elem_type in _SCALAR_STRUCT:
            byte_len = count * struct.calcsize(f"{endian}{_SCALAR_STRUCT[elem_type]}")
            if byte_len > _MAX_STRING_BYTES * 64:
                raise ValueError("GGUF metadata array byte span exceeds safe scan cap.")
            _skip_exact(stream, byte_len, file_size)
            return f"<array:{count}>"
        if elem_type == _STRING_TYPE_ID:
            # Validate UTF-8 incrementally while skipping large vocab arrays without storing millions of tokens in memory.
            for _ in range(count):
                _read_str(stream, file_size=file_size, capture=False, endian=endian)
            return f"<string_array:{count}>"
        for _ in range(count):
            _skip_or_read_value(stream, elem_type, file_size=file_size, capture=False, depth=depth + 1, endian=endian)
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
            ver_bytes = _read_exact(stream, 4)
            (le_version,) = struct.unpack("<I", ver_bytes)
            (be_version,) = struct.unpack(">I", ver_bytes)
            endian: Literal["<", ">"]
            if le_version in {2, 3}:
                version = le_version
                endian = "<"
            elif be_version == 3:
                version = be_version
                endian = ">"
            else:
                return {"compatible": False, "format_valid": False, "metadata_complete": False, "inference_ready": False,
                        "reason": f"Unsupported GGUF format version {le_version}; expected v2 or v3.",
                        "path": str(target), "version": le_version, "size_bytes": file_size}
            tensor_count, kv_count = struct.unpack(f"{endian}QQ", _read_exact(stream, 16))
            metadata: dict[str, Any] = {}
            metadata_types: dict[str, int] = {}
            seen_meta_keys: set[str] = set()
            wanted_prefixes = ("general.", "tokenizer.ggml.model", "tokenizer.ggml.pre")
            wanted_suffixes = (
                ".context_length",
                ".embedding_length",
                ".block_count",
                ".feed_forward_length",
                ".head_count",
                ".dimension_count",
                ".layer_norm_rms_epsilon",
            )
            inspected_kv = min(kv_count, _MAX_KV_SCAN)
            scan_complete = kv_count <= _MAX_KV_SCAN
            for _ in range(inspected_kv):
                key = _read_str(stream, file_size=file_size, capture=True, endian=endian) or ""
                if not key or "\x00" in key or len(key.encode("utf-8")) > _MAX_KEY_BYTES or not _META_KEY_RE.fullmatch(key):
                    raise ValueError(f"Invalid GGUF metadata key syntax or length: {key!r}")
                if key in seen_meta_keys:
                    raise ValueError(f"Duplicate GGUF metadata key: {key!r}")
                seen_meta_keys.add(key)
                (value_type,) = struct.unpack(f"{endian}I", _read_exact(stream, 4))
                want = key.startswith(wanted_prefixes) or key.endswith(wanted_suffixes)
                value = _skip_or_read_value(stream, value_type, file_size=file_size, capture=want, endian=endian)
                if want:
                    metadata[key] = value
                    metadata_types[key] = value_type
            raw_align = metadata.get("general.alignment", 32)
            if "general.alignment" in metadata and metadata_types.get("general.alignment") != 4:
                raise ValueError(
                    f"Invalid GGUF general.alignment type {metadata_types.get('general.alignment')}; expected UINT32 (4)."
                )
            if type(raw_align) is not int or raw_align < 8 or (raw_align % 8) != 0:
                raise ValueError(f"Invalid GGUF general.alignment value: {raw_align!r}")
            runtime_compatibility_issues: list[str] = []
            if (raw_align & (raw_align - 1)) != 0:
                runtime_compatibility_issues.append(
                    f"general.alignment={raw_align} is divisible by 8 (GGUF spec) but not a power of two required by llama.cpp."
                )
            tensor_records: list[tuple[str, tuple[int, ...], int, int]] = []
            seen_tensor_names: set[str] = set()
            tensor_table_scanned = False
            if scan_complete and tensor_count > 0:
                if tensor_count > _MAX_TENSOR_SCAN:
                    raise ValueError(f"GGUF tensor count {tensor_count} exceeds bounded scan limit {_MAX_TENSOR_SCAN}.")
                for _ in range(tensor_count):
                    t_name = _read_str(stream, file_size=file_size, capture=True, endian=endian) or ""
                    t_name_bytes = len(t_name.encode("utf-8"))
                    if not t_name or "\x00" in t_name or t_name_bytes > _MAX_TENSOR_NAME_BYTES:
                        raise ValueError("Empty, NUL-containing, or oversized (>64B) GGUF tensor name.")
                    if t_name_bytes >= _MAX_TENSOR_NAME_BYTES:
                        runtime_compatibility_issues.append(
                            f"Tensor name {t_name!r} is {t_name_bytes} bytes, exceeding llama.cpp's 63-byte GGML_MAX_NAME NUL-terminated limit."
                        )
                    if t_name in seen_tensor_names:
                        raise ValueError(f"Duplicate GGUF tensor name: {t_name!r}.")
                    seen_tensor_names.add(t_name)
                    (n_dims,) = struct.unpack(f"{endian}I", _read_exact(stream, 4))
                    if n_dims == 0 or n_dims > 4:
                        raise ValueError(f"Invalid GGUF tensor dimension count {n_dims} for {t_name!r} (expected 1..4).")
                    dims = struct.unpack(f"{endian}{n_dims}Q", _read_exact(stream, 8 * n_dims))
                    if any(d <= 0 for d in dims):
                        raise ValueError(f"Invalid zero/negative dimension in GGUF tensor {t_name!r}.")
                    ggml_type, offset = struct.unpack(f"{endian}IQ", _read_exact(stream, 12))
                    tensor_records.append((t_name, tuple(int(d) for d in dims), ggml_type, offset))
                tensor_table_scanned = True
            tensor_info_end = stream.tell()
        rem_align = tensor_info_end % raw_align
        tensor_data_offset = tensor_info_end + (raw_align - rem_align if rem_align else 0)
        tensor_payload_valid = False
        unsupported_types: list[int] = []
        tensor_table_status = "INCOMPLETE"
        if tensor_table_scanned and tensor_data_offset <= file_size:
            expected_rel_offset = 0
            saw_gap_unknown = False
            for t_name, dims, ggml_type, rel_offset in tensor_records:
                if rel_offset % raw_align != 0:
                    raise ValueError(
                        f"GGUF tensor {t_name!r} offset {rel_offset} is not aligned to general.alignment={raw_align}."
                    )
                if tensor_data_offset + rel_offset >= file_size:
                    raise ValueError(f"GGUF tensor {t_name!r} offset {rel_offset} exceeds file size {file_size}.")
                spec = _GGML_TYPE_SPECS.get(ggml_type)
                if spec is None:
                    if rel_offset < expected_rel_offset:
                        raise ValueError(
                            f"GGUF tensor {t_name!r} offset {rel_offset} overlaps prior tensor ending before {expected_rel_offset}."
                        )
                    unsupported_types.append(ggml_type)
                    saw_gap_unknown = True
                    continue
                blck, tsz = spec
                if blck > 1 and (dims[0] % blck) != 0:
                    raise ValueError(
                        f"GGUF tensor {t_name!r} first dimension {dims[0]} is not divisible by block size {blck}."
                    )
                if not saw_gap_unknown and rel_offset != expected_rel_offset:
                    raise ValueError(
                        f"GGUF tensor {t_name!r} offset {rel_offset} does not match expected aligned offset {expected_rel_offset}."
                    )
                if rel_offset < expected_rel_offset:
                    raise ValueError(
                        f"GGUF tensor {t_name!r} offset {rel_offset} overlaps prior tensor region before {expected_rel_offset}."
                    )
                outer_elems = 1
                for d in dims[1:]:
                    outer_elems *= d
                row_bytes = (dims[0] // blck) * tsz if blck > 1 else dims[0] * tsz
                tensor_bytes = row_bytes * outer_elems
                if tensor_data_offset + rel_offset + tensor_bytes > file_size:
                    raise ValueError(f"GGUF tensor {t_name!r} payload exceeds file size {file_size}.")
                padded_span = ((tensor_bytes + raw_align - 1) // raw_align) * raw_align
                expected_rel_offset = rel_offset + padded_span
            if unsupported_types:
                tensor_payload_valid = False
                tensor_table_status = "UNSUPPORTED_TENSOR_TYPE"
            else:
                tensor_payload_valid = True
                tensor_table_status = "VALID"
        elif tensor_table_scanned and tensor_data_offset > file_size:
            raise ValueError("GGUF tensor data section begins past end of file.")

        architecture = metadata.get("general.architecture")
        if architecture is not None and (not isinstance(architecture, str) or not _ARCH_RE.fullmatch(architecture)):
            raise ValueError(f"Invalid GGUF general.architecture identifier: {architecture!r}")
        context_length = metadata.get(f"{architecture}.context_length") if architecture else None
        tokenizer_model = metadata.get("tokenizer.ggml.model")
        valid_context_len = type(context_length) is int and context_length > 0
        arch_profile = _ARCH_REQUIRED_FIELDS.get(str(architecture or ""), ())
        arch_profile_verified = bool(architecture and architecture in _ARCH_REQUIRED_FIELDS)
        missing_meta: list[str] = []
        if not isinstance(architecture, str) or not architecture:
            missing_meta.append("general.architecture")
        if not isinstance(tokenizer_model, str) or not tokenizer_model.strip():
            missing_meta.append("tokenizer.ggml.model")
        if not valid_context_len:
            missing_meta.append(f"{architecture or '<arch>'}.context_length")
        if arch_profile_verified:
            for suffix, kind in arch_profile:
                full_key = f"{architecture}.{suffix}"
                if full_key == f"{architecture}.context_length":
                    continue
                val = metadata.get(full_key)
                if kind == "pos_int":
                    if type(val) is not int or val <= 0:
                        missing_meta.append(full_key)
                elif kind == "pos_float":
                    if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)) or float(val) <= 0.0:
                        missing_meta.append(full_key)
        has_quantized_tensors = any(ggml_type not in _UNQUANTIZED_TYPES for _, _, ggml_type, _ in tensor_records)
        if has_quantized_tensors:
            qv = metadata.get("general.quantization_version")
            if metadata_types.get("general.quantization_version") != 4 or type(qv) is not int or qv <= 0:
                missing_meta.append("general.quantization_version")

        if not scan_complete:
            return {
                "compatible": False,
                "format_valid": True,
                "metadata_complete": False,
                "inference_ready": False,
                "tensor_table_valid": False,
                "metadata_status": "INSUFFICIENT_METADATA",
                "architecture_profile_verified": arch_profile_verified,
                "endianness": "big" if endian == ">" else "little",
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
        metadata_complete = (
            not bool(missing_meta)
            and arch_profile_verified
            and isinstance(architecture, str)
            and isinstance(tokenizer_model, str)
            and valid_context_len
        )
        llama_cpp_compatible = not runtime_compatibility_issues and not unsupported_types
        inference_ready = bool(
            metadata_complete and tensor_count > 0 and tensor_payload_valid and llama_cpp_compatible
        )
        validation_status = (
            "INFERENCE_READY" if inference_ready
            else "UNSUPPORTED_TENSOR_TYPE" if unsupported_types
            else "RUNTIME_INCOMPATIBLE" if runtime_compatibility_issues and metadata_complete and tensor_count > 0 and tensor_payload_valid
            else "INSUFFICIENT_METADATA" if not metadata_complete
            else "INVALID_TENSOR_LAYOUT" if tensor_count <= 0 or not tensor_payload_valid
            else "FORMAT_VALID"
        )
        out: dict[str, Any] = {
            "compatible": True,
            "format_valid": True,
            "llama_cpp_compatible": llama_cpp_compatible,
            "runtime_compatibility_issues": runtime_compatibility_issues,
            "metadata_complete": metadata_complete,
            "inference_ready": inference_ready,
            "tensor_table_valid": bool(tensor_count > 0 and tensor_payload_valid and not unsupported_types),
            "tensor_table_status": tensor_table_status,
            "validation_status": validation_status,
            "architecture_profile_verified": arch_profile_verified,
            "endianness": "big" if endian == ">" else "little",
            "unsupported_tensor_types": sorted(set(unsupported_types)),
            "tensor_data_offset": tensor_data_offset if tensor_table_scanned else None,
            "metadata_status": "INSUFFICIENT_METADATA" if not metadata_complete else "COMPLETE",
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
            "trained_context_length": context_length if valid_context_len else None,
            "metadata": metadata,
        }
        if unsupported_types:
            out["reason"] = (
                f"GGUF tensor validation incomplete: unsupported/unknown GGML tensor type ID(s) "
                f"{sorted(set(unsupported_types))}; cannot verify payload sizing."
            )
        elif runtime_compatibility_issues:
            out["reason"] = "; ".join(runtime_compatibility_issues)
        elif metadata_complete and tensor_count == 0:
            out["reason"] = "GGUF contains zero tensors; metadata is complete but file is not inference-ready."
        elif not arch_profile_verified and not out.get("reason"):
            out["reason"] = f"GGUF architecture {architecture!r} lacks a verified required-metadata profile."
        return out
    except (OSError, ValueError, struct.error) as exc:
        return {"compatible": False, "format_valid": False, "llama_cpp_compatible": False,
                "runtime_compatibility_issues": [], "metadata_complete": False, "inference_ready": False,
                "tensor_table_valid": False, "tensor_table_status": "INVALID_TENSOR_LAYOUT",
                "validation_status": "INVALID_TENSOR_LAYOUT",
                "reason": f"Invalid or unreadable GGUF file ({exc}).", "path": str(target)}
