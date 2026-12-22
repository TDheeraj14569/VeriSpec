"""Bounded pure-Python GGUF header and metadata reader for offline verification."""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Any, BinaryIO

GGUF_MAGIC = b"GGUF"
_MAX_STRING_BYTES = 1_048_576
_MAX_ARRAY_SKIP = 10_000_000
_MAX_KV_SCAN = 256
_MAX_TENSOR_SCAN = 32_768
_MAX_ARRAY_DEPTH = 8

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
    try:
        return _read_exact(stream, length).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Invalid UTF-8 string in GGUF metadata.") from exc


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
            metadata_types: dict[str, int] = {}
            seen_meta_keys: set[str] = set()
            wanted_prefixes = ("general.", "tokenizer.ggml.model", "tokenizer.ggml.pre")
            inspected_kv = min(kv_count, _MAX_KV_SCAN)
            scan_complete = kv_count <= _MAX_KV_SCAN
            for _ in range(inspected_kv):
                key = _read_str(stream, file_size=file_size, capture=True) or ""
                if not key or "\x00" in key:
                    raise ValueError(f"Invalid empty or NUL-containing GGUF metadata key: {key!r}")
                if key in seen_meta_keys:
                    raise ValueError(f"Duplicate GGUF metadata key: {key!r}")
                seen_meta_keys.add(key)
                (value_type,) = struct.unpack("<I", _read_exact(stream, 4))
                want = key.startswith(wanted_prefixes) or key.endswith(
                    (".context_length", ".embedding_length", ".block_count", ".head_count")
                )
                value = _skip_or_read_value(stream, value_type, file_size=file_size, capture=want)
                if want:
                    metadata[key] = value
                    metadata_types[key] = value_type
            raw_align = metadata.get("general.alignment", 32)
            if "general.alignment" in metadata and metadata_types.get("general.alignment") != 4:
                raise ValueError(
                    f"Invalid GGUF general.alignment type {metadata_types.get('general.alignment')}; expected UINT32 (4)."
                )
            if type(raw_align) is not int or raw_align < 8 or (raw_align & (raw_align - 1)) != 0:
                raise ValueError(f"Invalid GGUF general.alignment value: {raw_align!r}")
            tensor_records: list[tuple[str, tuple[int, ...], int, int]] = []
            seen_tensor_names: set[str] = set()
            tensor_table_scanned = False
            if scan_complete and tensor_count > 0:
                if tensor_count > _MAX_TENSOR_SCAN:
                    raise ValueError(f"GGUF tensor count {tensor_count} exceeds bounded scan limit {_MAX_TENSOR_SCAN}.")
                for _ in range(tensor_count):
                    t_name = _read_str(stream, file_size=file_size, capture=True) or ""
                    if not t_name or "\x00" in t_name:
                        raise ValueError("Empty or NUL-containing GGUF tensor name.")
                    if t_name in seen_tensor_names:
                        raise ValueError(f"Duplicate GGUF tensor name: {t_name!r}.")
                    seen_tensor_names.add(t_name)
                    (n_dims,) = struct.unpack("<I", _read_exact(stream, 4))
                    if n_dims == 0 or n_dims > 4:
                        raise ValueError(f"Invalid GGUF tensor dimension count {n_dims} for {t_name!r} (expected 1..4).")
                    dims = struct.unpack(f"<{n_dims}Q", _read_exact(stream, 8 * n_dims))
                    if any(d <= 0 for d in dims):
                        raise ValueError(f"Invalid zero/negative dimension in GGUF tensor {t_name!r}.")
                    ggml_type, offset = struct.unpack("<IQ", _read_exact(stream, 12))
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
        context_length = metadata.get(f"{architecture}.context_length") if architecture else None
        tokenizer_model = metadata.get("tokenizer.ggml.model")
        valid_context_len = type(context_length) is int and context_length > 0
        missing_meta = [
            key
            for key, val in (
                ("general.architecture", architecture),
                ("tokenizer.ggml.model", tokenizer_model),
                (f"{architecture or '<arch>'}.context_length", context_length if valid_context_len else None),
            )
            if val is None or (isinstance(val, str) and not val.strip())
        ]
        if not scan_complete:
            return {
                "compatible": False,
                "format_valid": True,
                "metadata_complete": False,
                "inference_ready": False,
                "tensor_table_valid": False,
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
        metadata_complete = not bool(missing_meta) and isinstance(architecture, str) and isinstance(tokenizer_model, str) and valid_context_len
        inference_ready = bool(metadata_complete and tensor_count > 0 and tensor_payload_valid and not unsupported_types)
        validation_status = (
            "INFERENCE_READY" if inference_ready
            else "UNSUPPORTED_TENSOR_TYPE" if unsupported_types
            else "INSUFFICIENT_METADATA" if not metadata_complete
            else "INVALID_TENSOR_LAYOUT" if tensor_count <= 0 or not tensor_payload_valid
            else "FORMAT_VALID"
        )
        out: dict[str, Any] = {
            "compatible": True,
            "format_valid": True,
            "metadata_complete": metadata_complete,
            "inference_ready": inference_ready,
            "tensor_table_valid": bool(tensor_count > 0 and tensor_payload_valid and not unsupported_types),
            "tensor_table_status": tensor_table_status,
            "validation_status": validation_status,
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
        elif metadata_complete and tensor_count == 0:
            out["reason"] = "GGUF contains zero tensors; metadata is complete but file is not inference-ready."
        return out
    except (OSError, ValueError, struct.error) as exc:
        return {"compatible": False, "format_valid": False, "metadata_complete": False, "inference_ready": False,
                "tensor_table_valid": False, "tensor_table_status": "INVALID_TENSOR_LAYOUT",
                "validation_status": "INVALID_TENSOR_LAYOUT",
                "reason": f"Invalid or unreadable GGUF file ({exc}).", "path": str(target)}
