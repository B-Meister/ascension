#!/usr/bin/env python3
"""Minimal, dependency-free GGUF header/metadata inspector.

Reads only the GGUF header and key-value metadata section (not the tensor
data payload), so it works even on multi-gigabyte model files without
needing `llama-cpp-python` or the `gguf` package installed. Used here to
verify a model file's declared architecture and the ggml tensor types it
actually uses, since quantization scheme compatibility can't be safely
assumed from a filename alone.
"""
import struct
import sys

GGUF_MAGIC = 0x46554747  # "GGUF" little-endian

VALUE_TYPES = {
    0: ("uint8", "B"),
    1: ("int8", "b"),
    2: ("uint16", "H"),
    3: ("int16", "h"),
    4: ("uint32", "I"),
    5: ("int32", "i"),
    6: ("float32", "f"),
    7: ("bool", "?"),
    8: ("string", None),
    9: ("array", None),
    10: ("uint64", "Q"),
    11: ("int64", "q"),
    12: ("float64", "d"),
}

# Known ggml_type enum values as of recent llama.cpp (subset relevant here).
GGML_TYPES = {
    0: "F32", 1: "F16", 2: "Q4_0", 3: "Q4_1", 6: "Q5_0", 7: "Q5_1",
    8: "Q8_0", 9: "Q8_1", 10: "Q2_K", 11: "Q3_K", 12: "Q4_K", 13: "Q5_K",
    14: "Q6_K", 15: "Q8_K", 16: "IQ2_XXS", 17: "IQ2_XS", 18: "IQ3_XXS",
    19: "IQ1_S", 20: "IQ4_NL", 21: "IQ3_S", 22: "IQ2_S", 23: "IQ4_XS",
    24: "I8", 25: "I16", 26: "I32", 27: "I64", 28: "F64", 29: "IQ1_M",
    30: "BF16", 34: "TQ1_0", 35: "TQ2_0", 36: "MXFP4",
}


def read_string(f):
    (length,) = struct.unpack("<Q", f.read(8))
    return f.read(length).decode("utf-8", errors="replace")


def read_value(f, value_type):
    if value_type == 8:
        return read_string(f)
    if value_type == 9:
        (elem_type,) = struct.unpack("<I", f.read(4))
        (count,) = struct.unpack("<Q", f.read(8))
        values = [read_value(f, elem_type) for _ in range(count)]
        return values
    name, fmt = VALUE_TYPES[value_type]
    size = struct.calcsize(fmt)
    (val,) = struct.unpack(f"<{fmt}", f.read(size))
    return val


def inspect(path, max_tensors=5):
    with open(path, "rb") as f:
        magic_bytes = f.read(4)
        magic = struct.unpack("<I", magic_bytes)[0]
        if magic != GGUF_MAGIC:
            print(f"  NOT a valid GGUF file (bad magic: {magic_bytes!r})")
            return

        (version,) = struct.unpack("<I", f.read(4))
        (tensor_count,) = struct.unpack("<q", f.read(8))
        (kv_count,) = struct.unpack("<q", f.read(8))

        print(f"  GGUF version: {version}")
        print(f"  Tensor count: {tensor_count}")
        print(f"  Metadata KV count: {kv_count}")

        metadata = {}
        for _ in range(kv_count):
            key = read_string(f)
            (value_type,) = struct.unpack("<I", f.read(4))
            value = read_value(f, value_type)
            metadata[key] = value

        interesting_keys = [
            "general.architecture",
            "general.name",
            "general.quantization_version",
            "general.file_type",
            "general.size_label",
            "general.base_model.0.name",
        ]
        for key in interesting_keys:
            if key in metadata:
                print(f"  {key} = {metadata[key]!r}")

        # Read tensor_infos to collect the set of ggml tensor types actually used.
        type_counts = {}
        sample_tensors = []
        for i in range(tensor_count):
            name = read_string(f)
            (n_dims,) = struct.unpack("<I", f.read(4))
            dims = struct.unpack(f"<{n_dims}Q", f.read(8 * n_dims))
            (ggml_type,) = struct.unpack("<I", f.read(4))
            (offset,) = struct.unpack("<Q", f.read(8))
            type_counts[ggml_type] = type_counts.get(ggml_type, 0) + 1
            if i < max_tensors:
                sample_tensors.append((name, dims, ggml_type))

        print("  Tensor ggml_type usage:")
        for t, count in sorted(type_counts.items(), key=lambda x: -x[1]):
            label = GGML_TYPES.get(t, f"UNKNOWN({t})")
            print(f"    {label} (id={t}): {count} tensors")

        print(f"  First {len(sample_tensors)} tensors:")
        for name, dims, ggml_type in sample_tensors:
            label = GGML_TYPES.get(ggml_type, f"UNKNOWN({ggml_type})")
            print(f"    {name} dims={dims} type={label}")


if __name__ == "__main__":
    for path in sys.argv[1:]:
        print(f"\n=== {path} ===")
        try:
            inspect(path)
        except Exception as e:
            print(f"  ERROR reading file: {e}")
