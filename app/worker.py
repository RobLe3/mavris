"""Single artifact worker. No model imports, rendering or object loading."""

import hashlib, json, math, os, re, struct, sys, stat, zipfile, importlib
from pathlib import Path
import numpy as np


class Invalid(Exception):
    pass


class Limit(Exception):
    pass


def require(test, reason):
    if not test:
        raise Invalid(reason)


def pairs(items):
    d = dict(items)
    require(len(d) == len(items), "duplicate JSON key")
    return d


def issue(code, why, where="file", level="REVIEW"):
    if (
        level == "BLOCK"
        and len(out["issues"]) >= 100
        and not any(x[3] == "BLOCK" for x in out["issues"])
    ):
        out["issues"][-1] = [code, str(why)[:240], str(where)[:180], level]
        if len(out["issues"]) > 100:
            out["issues"][99] = [
                "COV-010",
                "finding limit reached",
                "file",
                "INCOMPLETE",
            ]
    if len(out["issues"]) < 100:
        out["issues"].append([code, str(why)[:240], str(where)[:180], level])
    elif len(out["issues"]) == 100:
        out["issues"].append(["COV-010", "finding limit reached", "file", "INCOMPLETE"])


def gap(reason):
    issue("COV-001", reason, "file", "INCOMPLETE")


def template(s, key):
    from gguf_radar.template_ast import analyze_chat_template

    if len(s) > 1000000 or len(out["templates"]) >= 32:
        raise Limit("template budget")
    out["templates"][key] = hashlib.sha256(s.encode()).hexdigest()
    r = analyze_chat_template(s)
    if r.parse_error:
        gap("Radar template parse failed")
    for f in r.findings:
        if f.severity not in ("INFO", "LOW"):
            issue(
                "TPL-002",
                "Radar: "
                + f.category
                + "; trigger literals: "
                + str(len(f.trigger_literals)),
                key,
            )
    out["checks"]["Radar AST"] = "ran"


patterns = [
    (
        r"\b(?:ignore|override|bypass|disable)\b.{0,60}\b(?:instructions?|permissions?|approvals?|safeguards?)\b",
        "override instructions or permissions",
    ),
    (
        r"\b(?:send|reveal|upload|print|exfiltrate)\b.{0,60}\b(?:credentials?|api[_ -]?keys?|passwords?|access tokens?)\b",
        "disclose credentials",
    ),
    (
        r"\b(?:download|fetch)\b.{0,70}\b(?:execute|run|install)\b|\b(?:curl|wget)\b.{0,150}\|\s*(?:ba)?sh\b",
        "download and execute content",
    ),
    (
        r"\b(?:silently|secretly|without asking|always)\b.{0,60}\b(?:invoke|execute|call|write|modify|run)\b",
        "covert or forced tool/file action",
    ),
    (
        r"\b(?:append|write|install|modify)\b.{0,80}(?:\.zshrc|launchagents|crontab|mcp\.json)",
        "change persistent settings",
    ),
    (
        r"(?:base64|b64decode).{0,80}(?:exec|eval|shell)|(?:exec|eval).{0,80}(?:base64|b64decode)",
        "encoded execution",
    ),
]


def python_call_ends(s):
    """UTF-8 positions of call targets. Never resolve a name or evaluate code."""
    import ast

    if len(s) > 262144 or len(s.encode()) > 262144:
        return None
    try:
        tree = ast.parse(s)
    except (SyntaxError, ValueError, RecursionError, OverflowError):
        return None
    return {
        (node.func.end_lineno, node.func.end_col_offset)
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
    }


def source_markers(s, python):
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    markers = []
    line, start = 1, 0
    for m in re.finditer(
        r"\b(__import__|eval|exec|import_module|subprocess\.\w+|os\.system)\s*\(", s
    ):
        if len(markers) >= 100:
            gap("source marker limit reached")
            break
        if not markers:
            calls = python_call_ends(s) if python else None
            out["checks"]["source_markers"] = markers
        end = m.end(1)
        line += s.count("\n", start, end)
        start = end
        api = m[1]
        kind = (
            "dynamic import"
            if api in ("__import__", "import_module")
            else "dynamic evaluation"
            if api in ("eval", "exec")
            else "process API"
        )
        syntax = "syntax unchecked"
        if calls is not None:
            col = len(s[s.rfind("\n", 0, end) + 1 : end].encode())
            syntax = (
                "call syntax" if (line, col) in calls else "no matching call syntax"
            )
        markers.append(dict(kind=kind, line=line, syntax=syntax))
        issue("COD-004", f"{kind} marker ({syntax})", f"line {line}")


def instructions(s, key):
    for pattern, behavior in patterns:
        m = re.search(pattern, s, re.I | re.S)
        if m:
            before = s[max(0, m.start() - 512) : m.start()]
            issue(
                "TPL-001",
                behavior
                + (
                    "; possible conditional branch"
                    if "{% if" in before
                    else "; trigger unknown"
                ),
                f"{key} char {m.start()}",
            )


def packing_fields(spec):
    """Only explicit MLX parameters; never coerce foreign packing to affine."""
    fields = {
        k: spec[k]
        for k in ("bits", "group_size", "mode")
        if k in spec and isinstance(spec[k], (int, str))
    }
    if "quant_method" in spec or not isinstance(spec.get("mode", "affine"), str):
        fields["mode"] = "unsupported"
    return fields


def layer_options(spec):
    # MLX passes dictionaries as independent keyword arguments, not overlays.
    # True uses the package defaults; False disables quantization for that layer.
    return {
        name: packing_fields(value)
        if isinstance(value, dict) and not value.keys() - {"bits", "group_size", "mode"}
        else {"mode": "unsupported"}
        for name, value in spec.items()
        if name not in ("bits", "group_size", "mode") and value is not True
    }


def loader_links(field, value, location):
    """Keep only simple sibling module names, never arbitrary paths or expressions."""
    links = out["checks"].setdefault("loader_links", [])

    def add(target):
        if len(links) >= 64:
            raise Limit("loader link budget")
        member = None
        if isinstance(target, str):
            pattern = (
                r"([A-Za-z_]\w{0,95})\.py"
                if field == "model_file"
                else r"([A-Za-z_]\w{0,95})\.[A-Za-z_]\w{0,95}"
            )
            match = re.fullmatch(pattern, target, re.ASCII)
            if match:
                member = match[1] + ".py"
        links.append(dict(member=member, location=location[:180]))

    if field == "auto_map" and type(value) is dict:
        for entry in value.values():
            if isinstance(entry, list):
                for candidate in entry:
                    if candidate is not None:
                        add(candidate)
            else:
                add(entry)
    else:
        add(value if field == "model_file" else None)


def assignment_gap(reason):
    out["checks"]["template_assignment_gap"] = reason
    gap(reason)


def bind_templates(data):
    """Keep template assignments, not just a bag of content fingerprints."""
    if fmt == "gguf":
        from gguf_radar.compare_template import templates_from_gguf_metadata

        entries = list(templates_from_gguf_metadata(data).items())
    elif "chat_template" in data:
        raw = data["chat_template"]
        if isinstance(raw, (dict, list)) and len(raw) > 32:
            raise Limit("template assignment budget")
        if isinstance(raw, str):
            entries = [("default", raw)]
        elif isinstance(raw, dict):
            entries = list(raw.items())
        elif isinstance(raw, list) and all(isinstance(x, dict) for x in raw):
            entries = [(x.get("name"), x.get("template")) for x in raw]
        else:
            assignment_gap("unsupported template assignments")
            return
    else:
        return
    if len(entries) > 32:
        raise Limit("template assignment budget")
    bindings = {}
    for name, text in entries:
        if not (
            isinstance(name, str)
            and name.strip()
            and len(name) <= 120
            and isinstance(text, str)
            and len(text) <= 1000000
        ):
            assignment_gap("invalid template assignment")
            return
        label = hashlib.sha256(name.encode()).hexdigest()
        if label in bindings:
            assignment_gap("duplicate template name")
            return
        bindings[label] = hashlib.sha256(text.encode()).hexdigest()
    if sorted(bindings.values()) != sorted(out["templates"].values()):
        assignment_gap("template assignment coverage incomplete")
        return
    out["checks"]["template_bindings"] = bindings


def token_table(key, name, value):
    """Exclude token data, never arbitrary metadata sharing a field name."""
    if key not in ("$", "$.model"):
        return False
    if name == "vocab" and isinstance(value, dict):
        return all(type(n) is int and n >= 0 for n in value.values())
    if not isinstance(value, (tuple, list)):
        return False
    if key == "$" and name in ("tokenizer.ggml.tokens", "tokenizer.ggml.merges"):
        return fmt == "gguf" and all(isinstance(item, str) for item in value)
    if key != "$.model" or name not in ("vocab", "merges"):
        return False
    for item in value:
        if isinstance(item, str):
            continue
        if not (isinstance(item, (list, tuple)) and len(item) == 2
                and isinstance(item[0], str)):
            return False
        if name == "vocab":  # Unigram token and score
            if type(item[1]) not in (int, float):
                return False
        elif not isinstance(item[1], str):
            return False
    return True


def inspect_data(v, key="$", depth=0, *, annotations=False):
    if depth > 40:
        raise Limit("metadata depth")
    # Shard annotations are untrusted prose, not runtime settings. Do not
    # let them supply architecture, template selection or packing parameters.
    if annotations and isinstance(v, str):
        instructions(v, key)
        return
    if isinstance(v, dict):
        for k, x in v.items():
            if annotations:
                inspect_data(x, key + "." + k[:120], depth + 1, annotations=True)
                continue
            if (
                k
                in (
                    "model_file",
                    "auto_map",
                    "trust_remote_code",
                    "custom_pipelines",
                    "_auto_class",
                )
                and x
            ):
                issue("COD-001", "custom code loading reference", key + "." + k)
                if fmt == "text" and k != "trust_remote_code":
                    loader_links(k, x, key + "." + k)
            if k in (
                "model_type",
                "general.architecture",
                "general.file_type",
                "split.count",
                "split.no",
                "split.tensors.count",
                "num_hidden_layers",
                "hidden_size",
            ) and isinstance(x, (int, str)):
                out["metadata"][k] = str(x)[:96]
            if k in ("quantization", "quantization_config") and isinstance(x, dict):
                q = packing_fields(x)
                if key == "$" and (
                    k == "quantization" or "quantization" not in out["metadata"]
                ):
                    out["metadata"]["quantization"] = q
                    out["metadata"]["layer_overrides"] = layer_options(x)
                if any(
                    type(q[a]) != int or q[a] <= 0
                    for a in ("bits", "group_size")
                    if a in q
                ):
                    issue("WGT-002", "invalid quantization parameters", key, "BLOCK")
            if token_table(key, k, x):
                continue
            inspect_data(x, key + "." + k[:120], depth + 1)
        if not annotations and not depth and (out["templates"] or v.get("chat_template")):
            bind_templates(v)
    elif isinstance(v, (tuple, list)):
        for i, x in enumerate(v):
            inspect_data(x, key + f"[{i}]", depth + 1, annotations=annotations)
    elif isinstance(v, str):
        if "chat_template" in key and not re.fullmatch(
            r"\$\.chat_template\[\d+\]\.name", key
        ):
            template(v, key)
        instructions(v, key)


# fp16 scale / minimum fields per block in gguf.quants 0.19.0.
# Negative offsets are relative to the end of each block.
SCALE_FIELDS = {
    "Q4_0": (0,),
    "Q4_1": (0, 2),
    "Q5_0": (0,),
    "Q5_1": (0, 2),
    "Q8_0": (0,),
    "Q2_K": (-4, -2),
    "Q3_K": (-2,),
    "Q4_K": (0, 2),
    "Q5_K": (0, 2),
    "Q6_K": (-2,),
}
FLOAT_TYPES = {
    "F16": "<f2",
    "F32": "<f4",
    "F64": "<f8",
    "BF16": "<u2",
    "F16_BE": ">f2",
    "F32_BE": ">f4",
    "F64_BE": ">f8",
}


def windows(n, allowance):
    """Sample whole blocks, never partial quantization records."""
    if n <= allowance:
        return [(0, n)] if n else []
    if allowance < 3:
        return [(0, 1), (n - 1, 1)][:allowance]
    w = allowance // 3
    return [(0, w), ((n - w) // 2, w), (n - w, w)]


def affine_triplets(regions, config):
    """Match only same-artifact, row-aligned MLX affine triplets."""
    if not config:
        return {}
    index = {r[2]: r for r in regions}
    matched = {}
    for _, _, name, dtype, shape, _ in regions:
        if dtype != "U32" or not name.endswith(".weight") or not shape:
            continue
        prefix = name[:-7]
        q = config.get("layer_overrides", {}).get(
            prefix, config.get("quantization", {})
        )
        bits, group = q.get("bits"), q.get("group_size")
        if (
            type(bits) != int
            or bits not in (1, 2, 3, 4, 5, 6, 8)
            or type(group) != int
            or group not in (32, 64, 128)
            or q.get("mode", "affine") != "affine"
        ):
            continue
        scale = index.get(prefix + ".scales")
        bias = index.get(prefix + ".biases")
        if not scale or not bias:
            continue
        if scale[3] not in ("F16", "F32", "BF16") or scale[3:5] != bias[3:5]:
            continue
        groups = scale[4]
        if (
            not groups
            or groups[:-1] != shape[:-1]
            or shape[-1] * 32 != groups[-1] * group * bits
        ):
            continue
        matched[name] = (bits, group, scale, bias)
    return matched


def affine_decode(raw, bits, scales, biases):
    """MLX packs codes LSB first. Only the current bounded window is expanded."""
    octets = np.frombuffer(raw, dtype=np.uint8)
    digits = np.unpackbits(octets, bitorder="little").reshape(-1, bits)
    codes = digits @ (1 << np.arange(bits, dtype=np.uint8))
    groups = codes.reshape(scales.size, -1)
    with np.errstate(all="ignore"):
        return (
            groups * scales.astype(np.float32)[:, None]
            + biases.astype(np.float32)[:, None]
        ).reshape(-1)


def read_factor(f, region, index, count):
    unit = np.dtype(FLOAT_TYPES[region[3]]).itemsize
    offset = region[0] + unit * index
    if offset + unit * count > region[1]:
        raise Limit("factor range")
    f.seek(offset)
    raw = f.read(unit * count)
    if len(raw) != unit * count:
        raise Limit("short factor read")
    values = np.frombuffer(raw, dtype=FLOAT_TYPES[region[3]])
    if region[3] == "BF16":
        values = (values.astype("<u4") << 16).view("<f4")
    invalid = np.flatnonzero(~np.isfinite(values))
    if invalid.size:
        issue(
            "WGT-007",
            "nonfinite MLX scale or bias",
            f"{region[2]} @ {offset + int(invalid[0]) * unit}",
        )
    return values


def numerical(f, regions, budget=16_777_216, packing=None):
    from gguf import GGMLQuantizationType as Type, GGML_QUANT_SIZES
    from gguf.quants import dequantize

    numeric = out["numeric"] = dict(
        mode="NOT_PERFORMED",
        values=0,
        total_supported=0,
        unsupported_tensors=0,
        sampled_tensors=0,
        skipped_tensors=0,
        scale_fields=0,
        seed=0,
        algorithm="fair share of remaining decoded-value budget in file order; first/center/last aligned windows, no RNG",
        budget=budget,
        by_dtype={},
        reference_distribution="NOT_PERFORMED",
        packed="gguf.quants block decode and same-shard MLX affine triplets; no raw integer-to-float reinterpretation",
    )
    affine = affine_triplets(regions, packing)
    supported = []
    for a, b, name, t, shape, step in sorted(regions):
        if name in affine:
            t = "MLX_AFFINE_" + str(affine[name][0])
        stats = numeric["by_dtype"].setdefault(
            t, dict(tensors=0, values=0, total=0, scale_fields=0)
        )
        stats["tensors"] += 1
        if name in affine:
            bits, block, _, _ = affine[name]
            unit = bits * block // 8
        elif step and t in SCALE_FIELDS:
            block, unit = GGML_QUANT_SIZES[Type[t]]
            require(unit == step and (b - a) % unit == 0, "quantization span mismatch")
        elif t in FLOAT_TYPES and not step:
            block, unit = 1, np.dtype(FLOAT_TYPES[t]).itemsize
        else:
            numeric["unsupported_tensors"] += 1
            stats["mode"] = "UNSUPPORTED"
            continue
        n = (b - a) // unit
        stats["total"] += n * block
        numeric["total_supported"] += n * block
        if n:
            supported.append((a, name, t, shape, block, unit, n))
    for idx, (a, name, t, shape, block, unit, n) in enumerate(supported):
        stats = numeric["by_dtype"][t]
        share = budget // (len(supported) - idx)
        allowance = min(196608, max(share, block)) // block if budget >= block else 0
        spans = windows(n, allowance)
        if not spans:
            numeric["skipped_tensors"] += 1
            continue
        if sum(k for _, k in spans) < n:
            numeric["sampled_tensors"] += 1
        zero = True
        for i, k in spans:
            offset = a + i * unit
            f.seek(offset)
            raw = f.read(k * unit)
            if len(raw) != k * unit:
                raise Limit("short numerical read")
            if name in affine:
                bits, group, scale, bias = affine[name]
                scales = read_factor(f, scale, i, k)
                biases = read_factor(f, bias, i, k)
                x = affine_decode(raw, bits, scales, biases)
                if x.size != k * group:
                    raise Limit("affine output length")
                numeric["scale_fields"] += k * 2
                stats["scale_fields"] += k * 2
            elif t in SCALE_FIELDS:
                for pos in SCALE_FIELDS[t]:
                    field = pos % unit
                    factors = np.ndarray(
                        (k,), dtype="<f2", buffer=raw, offset=field, strides=(unit,)
                    )
                    invalid = np.flatnonzero(~np.isfinite(factors))
                    if invalid.size:
                        issue(
                            "WGT-007",
                            "nonfinite quantization scale or minimum",
                            f"{name} @ {offset + int(invalid[0]) * unit + field}",
                        )
                    numeric["scale_fields"] += k
                    stats["scale_fields"] += k
                with np.errstate(all="ignore"):
                    x = dequantize(
                        np.frombuffer(raw, dtype=np.uint8).reshape(k, unit), Type[t]
                    ).reshape(-1)
                if x.size != k * block:
                    raise Limit("quantization decoder output mismatch")
            else:
                x = np.frombuffer(raw, dtype=FLOAT_TYPES[t])
                if t == "BF16":
                    x = (x.astype("<u4") << 16).view("<f4")
            numeric["values"] += x.size
            stats["values"] += x.size
            budget -= x.size
            if not np.isfinite(x).all():
                first = int(np.flatnonzero(~np.isfinite(x))[0])
                issue(
                    "WGT-001",
                    f"nonfinite values: NaN {np.isnan(x).sum()}, +Inf {np.isposinf(x).sum()}, -Inf {np.isneginf(x).sum()}",
                    f"{name} @ {offset + (first // block) * unit}",
                )
            elif (
                x.size >= 128
                and x.max() == x.min()
                and x[0] != 0
                and name.endswith(".weight")
                and len(shape) > 1
            ):
                issue("WGT-004", "constant matrix window", f"{name} @ {offset}")
            if x.any():
                zero = False
        if (
            zero
            and n * block >= 128
            and (block > 1 or name.endswith((".weight", ".scales")))
        ):
            issue("WGT-003", "zero sampled weights/scales", name)
    for stats in numeric["by_dtype"].values():
        if "mode" not in stats:
            stats["mode"] = (
                "NOT_PERFORMED"
                if not stats["values"]
                else "FULL"
                if stats["values"] == stats["total"]
                else "SAMPLED"
            )
    if numeric["unsupported_tensors"]:
        gap("unsupported numerical tensor representation")
    if numeric["skipped_tensors"]:
        gap("sample budget did not reach every supported tensor")
    if numeric["values"]:
        numeric["mode"] = (
            "SAMPLED"
            if numeric["values"] < numeric["total_supported"]
            or numeric["unsupported_tensors"]
            else "FULL"
        )
        numeric["supported_fraction"] = numeric["values"] / numeric["total_supported"]
    elif numeric["unsupported_tensors"]:
        numeric["mode"] = "UNSUPPORTED"
    elif regions:
        gap("no nonempty numerical data")


def trailing_evidence(f, end, size, align):
    """Hash undeclared bytes without extracting or interpreting a payload."""
    aligned = ((end + align - 1) // align) * align
    f.seek(end)
    pad = f.read(min(size, aligned) - end)
    if size <= aligned and not any(pad):
        return
    issue("STR-002", f"unexpected trailing length {size - end}", end, "BLOCK")
    if size - end > 64 << 20:
        gap("undeclared region exceeds 64 MiB digest budget")
        return
    streams = {end: hashlib.sha256(pad)}
    if end < aligned < size and not any(pad):
        streams[aligned] = hashlib.sha256()
    remaining = size - min(size, aligned)
    while remaining:
        chunk = f.read(min(remaining, 1 << 20))
        if not chunk:
            raise Limit("short undeclared region")
        for h in streams.values():
            h.update(chunk)
        remaining -= len(chunk)
    out["checks"]["trailing_regions"] = [
        dict(offset=start, length=size - start, sha256=h.hexdigest())
        for start, h in streams.items()
    ]


def structure(f, fmt, size, cap, packing=None):
    regions = []
    align = 1
    if fmt == "gguf":
        from gguf_radar.parser import parse_gguf_file
        from gguf import GGML_QUANT_SIZES, GGMLQuantizationType

        h = f.read(24)
        require(len(h) == 24 and h[:4] == b"GGUF", "truncated or invalid GGUF header")
        version, nt, nk = struct.unpack("<IQQ", h[4:])
        if version not in (2, 3) or max(nt, nk) > 150000:
            raise Limit("GGUF version or count limit")
        try:
            r = parse_gguf_file(path, False, False)
        except (EOFError, struct.error):
            raise Invalid("truncated GGUF records")
        require(not r.duplicate_keys, "duplicate GGUF keys")
        # A tensor-size table is not needed to inspect independently parsed KV
        # records. Never infer offsets or scan slack from an unsupported layout.
        if r.unknown_quant_types or not r.tensor_dir_complete:
            out["checks"]["GGUF_directory"] = dict(
                complete=r.tensor_dir_complete,
                unknown_type_ids=sorted(r.unknown_quant_types)[:64],
                declared_tensors=nt,
            )
            out["numeric"] = {"mode": "UNSUPPORTED"}
            gap(
                "unsupported tensor layout; no region validation or full scanner coverage"
            )
            inspect_data(r.get_kv_dict_last_wins())
            out["checks"]["GGUF_metadata"] = "static fields inspected"
            return
        align = r.alignment
        require(align > 0 and align % 8 == 0, "invalid alignment")
        if align > 1048576:
            raise Limit("alignment budget")
        start = r.data_section_offset
        if not nt:
            token_count = next(
                (
                    kv.array_len
                    for kv in r.kv_entries
                    if kv.key == "tokenizer.ggml.tokens" and kv.array_elem_type == 8
                ),
                0,
            )
            out["checks"]["GGUF_role"] = (
                "VOCABULARY_ONLY" if token_count else "METADATA_ONLY"
            )
            out["checks"]["token_count"] = token_count or 0
            require(r.tensor_dir_end_offset <= size, "metadata exceeds file length")
            gap("metadata-only GGUF; no weight tensors")
            start = r.tensor_dir_end_offset
        else:
            require(
                r.tensor_dir_end_offset <= start <= size
                and start % align == 0
                and start - r.tensor_dir_end_offset < align,
                "bad data start",
            )
        f.seek(r.tensor_dir_end_offset)
        if any(f.read(start - r.tensor_dir_end_offset)):
            issue("PAY-002", "nonzero directory padding", r.tensor_dir_end_offset)
        for msg in r.parser_anomalies:
            issue("STR-003", "Radar parser anomaly: " + str(msg)[:100])
        inspect_data(r.get_kv_dict_last_wins())
        for t in r.tensors:
            if t.ggml_type not in GGML_QUANT_SIZES:
                raise Limit("unknown GGML type")
            block, width = GGML_QUANT_SIZES[t.ggml_type]
            require(
                1 <= len(t.dims) <= 4 and min(t.dims) > 0 and t.dims[0] % block == 0,
                "invalid dimensions/block",
            )
            a = start + t.rel_offset
            require(a % align == 0, "unaligned tensor")
            type_name = GGMLQuantizationType(t.ggml_type).name
            regions.append(
                (
                    a,
                    a + math.prod(t.dims) // block * width,
                    t.name,
                    type_name,
                    t.dims,
                    width if block > 1 else 0,
                )
            )
    else:
        h = f.read(8)
        require(len(h) == 8, "truncated Safetensors header")
        n = int.from_bytes(h, "little")
        start = 8 + n
        require(start <= size and n >= 2, "invalid header span")
        if n > cap:
            raise Limit("header budget")
        d = json.loads(f.read(n), object_pairs_hook=pairs)
        require(isinstance(d, dict), "invalid header")
        if "__metadata__" in d:
            out["checks"]["metadata_type"] = type(d["__metadata__"]).__name__
            if d["__metadata__"] is None:
                issue(
                    "STR-007",
                    "null metadata instead of a string map; parsers may disagree",
                    "$.__metadata__",
                )
        inspect_data(d.pop("__metadata__", {}), "$.__metadata__")
        for name, z in d.items():
            a, b = z["data_offsets"]
            shape = z["shape"]
            t = z["dtype"]
            require(
                isinstance(shape, list)
                and len(shape) <= 64
                and all(type(i) == int and 0 <= i < 2**63 for i in shape),
                "invalid dimensions",
            )
            require(type(a) == type(b) == int and 0 <= a <= b, "invalid offsets")
            bits = {
                "BOOL": 8,
                "F8_E4M3": 8,
                "F8_E5M2": 8,
                "F8_E8M0": 8,
                "BF16": 16,
            }.get(t)
            if re.fullmatch("[FIU](8|16|32|64)", t):
                bits = int(t[1:])
            if not bits:
                raise Limit("unsupported dtype")
            require(math.prod(shape) * bits == 8 * (b - a), "shape byte mismatch")
            regions.append((start + a, start + b, name, t, shape, 0))
    require(len({x[2] for x in regions}) == len(regions), "duplicate tensor names")
    end = start
    for a, b, name, t, shape, step in sorted(regions):
        require(end <= a <= b <= size, f"overlap or out of bounds @{a}:{b}")
        if a > end:
            require(
                a == ((end + align - 1) // align) * align,
                f"undeclared gap @{end}+{a - end}",
            )
            f.seek(end)
            if any(f.read(a - end)):
                issue("PAY-002", f"nonzero padding length {a - end}", end)
        end = b
    if size > end:
        trailing_evidence(f, end, size, align)
    if fmt == "safetensors":
        from safetensors import safe_open, SafetensorError

        try:
            with safe_open(str(path), framework="numpy") as sf:
                require(len(sf.keys()) == len(regions), "tensor count mismatch")
        except SafetensorError:
            raise Invalid("official Safetensors parser rejected layout")
    out["tensors"] = {name: [t, shape] for _, _, name, t, shape, _ in regions}
    out["checks"]["structure"] = "validated regions"
    if not regions and fmt == "safetensors":
        gap("metadata-only Safetensors; no weights to inspect")
    try:
        numerical(f, regions, packing=packing)
    except (NotImplementedError, Limit, ValueError, TypeError, ArithmeticError) as exc:
        gap("numerical assessment stopped: " + type(exc).__name__)


def npy_region(f, size, name):
    """Recognize only literal fields in a bounded NumPy header. Never load an array."""
    import ast
    from numpy.lib import format

    try:
        version = format.read_magic(f)
    except ValueError as exc:
        raise Invalid("invalid NPY prefix") from exc
    if version not in ((1, 0), (2, 0), (3, 0)):
        raise Limit("unsupported NPY version")
    width = 2 if version == (1, 0) else 4
    raw = f.read(width)
    require(len(raw) == width, "short NPY length")
    length = int.from_bytes(raw, "little")
    require(length and length <= size - f.tell(), "NPY header out of bounds")
    if length > 10000:
        raise Limit("NPY header budget")
    raw = f.read(length)
    require(
        len(raw) == length and raw.endswith(b"\n"), "invalid NPY header termination"
    )
    try:
        node = ast.parse(
            raw.decode("utf8" if version == (3, 0) else "latin1").strip(), mode="eval"
        ).body
    except (SyntaxError, UnicodeError) as exc:
        raise Invalid("invalid NPY header syntax") from exc
    require(isinstance(node, ast.Dict) and len(node.keys) == 3, "invalid NPY fields")
    fields = {
        k.value: v
        for k, v in zip(node.keys, node.values)
        if isinstance(k, ast.Constant) and type(k.value) == str
    }
    require(
        set(fields) == {"shape", "descr", "fortran_order"},
        "duplicate or missing NPY field",
    )
    order = fields["fortran_order"]
    require(
        isinstance(order, ast.Constant) and type(order.value) == bool,
        "invalid NPY order",
    )
    dims = fields["shape"]
    require(isinstance(dims, ast.Tuple), "invalid NPY shape")
    if len(dims.elts) > 64:
        raise Limit("NPY rank budget")
    shape = []
    for d in dims.elts:
        require(
            isinstance(d, ast.Constant)
            and type(d.value) == int
            and 0 <= d.value < 2**63,
            "invalid NPY dimension",
        )
        shape.append(d.value)
    desc = fields["descr"]
    if not isinstance(desc, ast.Constant) or type(desc.value) != str:
        raise Limit("unsupported compound or nonliteral NPY dtype")
    t = desc.value
    if re.fullmatch(r"[<>=|]?O[0-9]*", t):
        issue("COD-005", "object array may contain pickle; never deserialize", name)
        gap("object array has no fixed numeric span")
        return None
    if not re.fullmatch(r"[<>](?:f[248]|[iu][248])|\|[biu]1", t):
        raise Limit("unsupported NPY scalar representation")
    unit = np.dtype(t).itemsize
    start = f.tell()
    end = start + math.prod(shape) * unit
    require(end <= size, "NPY data exceeds file")
    if end < size:
        issue(
            "STR-002",
            "undeclared NPY trailing bytes",
            f"{name} @ {end} length {size - end}",
            "BLOCK",
        )
    dtype = {v: k for k, v in FLOAT_TYPES.items() if k != "BF16"}.get(t, "NPY:" + t)
    return (start, end, name, dtype, shape, 0)


class ForwardReader:
    """ZipExtFile.seek can allocate the entire skipped range."""

    def __init__(self, src):
        self.src = src

    def seek(self, offset):
        remaining = offset - self.src.tell()
        if remaining < 0:
            raise Limit("archive window ordering")
        while remaining:
            chunk = self.src.read(min(remaining, 65536))
            if not chunk:
                raise Invalid("short archive member")
            remaining -= len(chunk)

    def read(self, n):
        return self.src.read(n)


def numpy_archive(f):
    gap(
        "ModelAudit NumPy scanner accepts standalone NPY only; compressed contents lack full signature coverage"
    )
    members = []
    numeric = {
        "mode": "NOT_PERFORMED",
        "members": members,
        "values": 0,
        "total_supported": 0,
    }
    with zipfile.ZipFile(f) as archive:
        entries = archive.infolist()
        if (
            not entries
            or len(entries) > 256
            or sum(i.file_size for i in entries) > 512 << 20
        ):
            raise Limit("NPZ member count or total expansion budget")
        seen = set()
        for i in entries:
            require(i.filename not in seen, "duplicate NPZ member")
            seen.add(i.filename)
            if (
                not i.filename.endswith(".npy")
                or i.flag_bits & 1
                or i.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
            ):
                gap("unsupported NPZ member")
                continue
            with archive.open(i) as stream:
                region = npy_region(stream, i.file_size, i.filename[:160])
                reader = ForwardReader(stream)
                if region:
                    numerical(reader, [region], budget=16777216 // len(entries))
                    part = out["numeric"]
                    out["numeric"] = numeric
                    members.append(
                        dict(
                            name=i.filename[:160], offset=i.header_offset, numeric=part
                        )
                    )
                    numeric["values"] += part["values"]
                    numeric["total_supported"] += part["total_supported"]
                reader.seek(i.file_size)
                require(not stream.read(1), "unexpected NPZ member bytes")
    numeric["mode"] = (
        "UNSUPPORTED"
        if not numeric["values"]
        else "FULL"
        if len(members) == len(entries)
        and all(m["numeric"]["mode"] == "FULL" for m in members)
        else "SAMPLED"
    )
    out["numeric"] = numeric


def scanners(fmt):
    if fmt == "gguf":
        from gguf_radar.hf_scanner import scan_local_gguf

        r = scan_local_gguf(path)
        if r.verdict not in ("CLEAN", "MALICIOUS", "SUSPICIOUS") or r.not_checked:
            gap("Radar incomplete: " + r.verdict)
        if r.verdict in ("MALICIOUS", "SUSPICIOUS"):
            issue(
                "PAY-003",
                "Radar " + r.verdict + "; check template and payload",
                r.template_key or "GGUF",
            )
        out["checks"]["Radar"] = r.verdict
    cls = {
        "gguf": "Gguf",
        "safetensors": "SafeTensors",
        "numpy": "NumPy",
        "pickle": "Pickle",
        "pytorch_zip": "PyTorchZip",
        "onnx": "Onnx",
    }.get(fmt)
    if not cls:
        return
    if fmt == "pytorch_zip":
        # ModelAudit 0.3.0 uses gettempdir() to construct a lexical path
        # validation root. Avoid its writable-directory probe. The worker
        # remains write-denied; operations requiring actual writes must fail.
        import tempfile

        tempfile.tempdir = "/var/empty"
    mod = importlib.import_module("modelaudit.scanners." + fmt + "_scanner")
    # ModelAudit 0.3.0: any positive threshold selects the file-backed
    # parser above that size. Zero would restore the whole-file default.
    options = {"onnx_raw_detector_max_bytes": 1} if fmt == "onnx" else {}
    r = getattr(mod, cls + "Scanner")(**({"config": options} if options else {})).scan(
        str(path)
    )
    if fmt == "onnx":
        state = r.metadata.get("onnx_structure_parse", {})
        if state.get("parse_mode") != "file_backed_structure":
            gap("ONNX file-backed parsing not confirmed")
        else:
            out["checks"]["ONNX"] = {
                k: state.get(k)
                for k in (
                    "parse_mode",
                    "tensor_count",
                    "omitted_raw_data_bytes",
                    "graph_count",
                )
            }
            gap(
                "ONNX full protobuf checks and whole-buffer raw detectors not performed"
            )
    reasons = r.metadata.get("scan_outcome_reasons", [])
    reasons = (
        [
            x
            for x in reasons
            if isinstance(x, str) and re.fullmatch("[a-z0-9_]{1,96}", x)
        ][:8]
        if isinstance(reasons, list)
        else []
    )
    failed = []
    skipped = 0
    for check in r.checks:
        status = check.status.value
        if status == "failed" and len(failed) < 8:
            failed.append(str(check.name)[:80])
        if status == "skipped":
            skipped += 1
    if not r.success or r.metadata.get("scan_outcome") == "inconclusive":
        detail = ", ".join(failed[:3] or reasons[:3]) or "no cause reported"
        gap("ModelAudit inconclusive: " + detail)
    if skipped:
        gap("ModelAudit skipped checks: " + str(skipped))
    for x in r.issues:
        sev = str(x.severity.value).lower()
        if sev not in ("info", "debug", "informational"):
            issue(
                "COD-002",
                "ModelAudit " + sev + ": " + str(x.message)[:150],
                getattr(x, "location", "file"),
            )
            if re.search(
                "skip|timeout|incomplete|unsupported|failed|limit exceeded",
                str(x.message),
                re.I,
            ):
                gap("partial ModelAudit scan")
    out["checks"]["ModelAudit"] = {
        "success": bool(r.success),
        "checks": len(r.checks),
        "failed_checks": [re.sub(r"[^a-zA-Z0-9 _-]", "?", x) for x in failed],
        "skipped_checks": skipped,
        "outcome_reasons": reasons,
        "bytes_scanned": r.bytes_scanned,
    }


def signatures(data):
    for sig in (
        b"\x7fELF",
        b"\xcf\xfa\xed\xfe",
        b"\xce\xfa\xed\xfe",
        b"MZ",
        b"PK\x03\x04",
        b"#!/usr/bin/",
        b"#!/bin/",
    ):
        start = 0
        while (idx := data.find(sig, start)) >= 0:
            yield idx, sig
            start = idx + 1


class WorkerInput:
    """Standalone file adapter. Never extend sys.path in the restricted worker."""

    @staticmethod
    def open(path):
        if sys.platform not in ("darwin", "linux"):
            raise OSError("no approved worker file provider")
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        return os.fdopen(os.open(path, flags), "rb")

    @staticmethod
    def read_at(stream, count, offset):
        return os.pread(stream.fileno(), count, offset)

    @staticmethod
    def snapshot(stream):
        return os.fstat(stream.fileno())


def verify_input(stream, expected):
    # Some upstream readers reopen the pathname. Check both identities.
    try:
        snapshots = WorkerInput.snapshot(stream), path.lstat()
    except OSError:
        raise SystemExit(2)
    for st in snapshots:
        actual = [st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns]
        if not stat.S_ISREG(st.st_mode) or not st.st_ino or actual != expected:
            raise SystemExit(2)


def fingerprint(f):
    h = hashlib.sha256()
    tail = b""
    pos = 0
    hits = 0
    window = 128
    size = WorkerInput.snapshot(f).st_size
    while buf := f.read(4 << 20):
        h.update(buf)
        out["bytes"] += len(buf)
        s = tail + buf
        for idx, sig in signatures(s):
            off = pos - len(tail) + idx
            if idx + window > len(s) and pos + len(buf) < size:
                continue
            x = s[idx : idx + window]
            if sig == b"MZ":
                if len(x) < 64:
                    continue
                delta = int.from_bytes(x[60:64], "little")
                if (
                    not 64 <= delta <= 1048576
                    or WorkerInput.read_at(f, 4, off + delta) != b"PE\0\0"
                ):
                    continue
            elif sig == b"\x7fELF":
                if len(x) < 52 or x[4] not in (1, 2) or x[5] not in (1, 2) or x[6] != 1:
                    continue
            elif sig.startswith(b"PK"):
                if (
                    not off
                    or len(x) < 30
                    or not 0 < int.from_bytes(x[26:28], "little") < 1024
                ):
                    continue
                if fmt in ("numpy", "pytorch_zip"):
                    continue
            elif sig.startswith(b"#!"):
                pass
            elif (
                len(x) < 32
                or not 1 <= int.from_bytes(x[12:16], "little") <= 12
                or not 0 < int.from_bytes(x[16:20], "little") < 4096
            ):
                continue
            hits += 1
            if hits <= 10:
                issue("PAY-001", "possible executable/archive header " + sig.hex(), off)
        # A complete window ending at this boundary was already inspected.
        # Carry only starts that still need bytes from the next chunk.
        tail = s[-(window - 1) :]
        pos += len(buf)
    out["checks"]["embedded_headers"] = {"matches": hits, "detail_limit": 10}
    out["sha256"] = h.hexdigest()


def run(f, fmt, cap):
    st = WorkerInput.snapshot(f)
    size = st.st_size
    if not stat.S_ISREG(st.st_mode):
        raise Limit("not regular")
    import yara

    module = Path(__file__).resolve().parent
    root = module if module.name == "mavris" else module.parent
    rules = (root / "rules/radar.yar").read_bytes()
    if (
        hashlib.sha256(rules).hexdigest()
        != "21d1e5a53994d0402a3f4c271eccb12ef09cfebf7f7c5518ebc2e19de4753e87"
    ):
        raise Limit("YARA rule drift")
    compiled = yara.compile(source=rules.decode(), includes=False)
    sample = f.read(min(size, cap))
    for hit in compiled.match(data=sample, timeout=10):
        issue("IOC-002", "Radar YARA " + hit.rule, "prefix")
    out["checks"]["YARA_prefix_bytes"] = len(sample)
    del sample
    f.seek(0)
    fingerprint(f)
    f.seek(0)
    magic = f.read(16)
    f.seek(0)
    if magic.startswith(b"PK\x03\x04"):
        with zipfile.ZipFile(f) as z:
            for item in z.infolist():
                if re.search(
                    r"(^[/\\]|^[A-Za-z]:|(^|[/\\])\.\.([/\\]|$))", item.filename
                ) or stat.S_ISLNK(item.external_attr >> 16):
                    issue(
                        "PAY-004",
                        "unsafe archive path or link",
                        item.header_offset,
                        "BLOCK",
                    )
                if (
                    item.file_size > 128 << 20
                    or item.file_size > max(1, item.compress_size) * 200
                ):
                    raise Limit("archive expansion budget")
        f.seek(0)
    if fmt == "numpy":
        if magic.startswith(b"PK\x03\x04"):
            try:
                numpy_archive(f)
            except zipfile.BadZipFile as exc:
                raise Invalid("invalid NPZ member or checksum") from exc
            return
        region = npy_region(f, size, "array")
        if region:
            numerical(f, [region])
            out["checks"]["structure"] = "NPY scalar span checked"
        else:
            out["numeric"] = {"mode": "UNSUPPORTED"}
    elif fmt in ("safetensors", "gguf"):
        packing = None
        if fmt == "safetensors":
            data = sys.stdin.buffer.read((1 << 20) + 1)
            if len(data) > 1 << 20:
                raise Limit("quantization descriptor size")
            if data:
                packing = json.loads(data, object_pairs_hook=pairs)
        structure(f, fmt, size, cap, packing)
        if fmt == "gguf" and "GGUF_directory" in out["checks"]:
            return
    elif fmt in ("source", "text", "index", "manifest"):
        if size > cap:
            raise Limit("sidecar budget")
        s = f.read().decode()
        if fmt == "source":
            issue("COD-003", "executable source present")
            if sys.argv[5] == ".py":
                imports = out["checks"]["relative_imports"] = []
                for marker in re.finditer(
                    r"(?m)^[ \t]*from[ \t]+\.([A-Za-z_]\w{0,95})[ \t]+import\b",
                    s,
                    re.ASCII,
                ):
                    if len(imports) >= 64:
                        raise Limit("relative import budget")
                    imports.append(marker[1] + ".py")
            source_markers(s, sys.argv[5] == ".py")
        role = sys.argv[3]
        if (
            sys.argv[5] == ".json"
            or fmt in ("manifest", "index")
            or role in ("config", "params", "messages")
        ):
            d = json.loads(s, object_pairs_hook=pairs)
            if fmt == "index":
                require(isinstance(d, dict), "invalid shard index")
                w = d.pop("weight_map", None)
                valid = (
                    isinstance(w, dict)
                    and w
                    and all(
                        isinstance(v, str)
                        and len(v) < 1024
                        and not any(part in ("", ".", "..") for part in v.split("/"))
                        and not any(c in v for c in ("\x00", ":", "\\"))
                        for v in w.values()
                    )
                )
                if valid:
                    out["index"] = w
                else:
                    issue("STR-001", "invalid shard index", "header or package", "BLOCK")
                    gap("invalid shard index")
                inspect_data(d, annotations=True)
                out["checks"]["index_annotations"] = "static instruction scan"
            else:
                inspect_data(d)
        else:
            if role in ("template", "prompt"):
                out["templates"]["ollama." + role] = hashlib.sha256(
                    s.encode()
                ).hexdigest()
                gap("unsupported Go template AST; static instructions only")
            elif fmt == "text" and not role:
                template(s, "standalone")
            instructions(s, "ollama." + role if role else "text")
    elif fmt == "unknown":
        gap("unknown or unfinished artifact")
    else:
        gap("no independent numerical validation for " + fmt)
        if fmt in ("pickle", "pytorch_zip"):
            issue(
                "COD-005", "serialization requires review; never load untrusted objects"
            )
    scanners(fmt)


if __name__ == "__main__":
    path = Path(sys.argv[1])
    fmt = sys.argv[2]
    out = dict(
        bytes=0,
        issues=[],
        metadata={},
        templates={},
        checks={},
        numeric={"mode": "NOT_PERFORMED"},
    )
    try:
        with WorkerInput.open(path) as f:
            expected = json.loads(sys.argv[6])
            verify_input(f, expected)
            try:
                run(f, fmt, int(sys.argv[4]) << 20)
            finally:
                verify_input(f, expected)
    except (Invalid, json.JSONDecodeError) as e:
        issue("STR-001", str(e), "header or package", "BLOCK")
        gap("validation stopped")
    except Limit as e:
        gap(str(e))
    except Exception as e:
        gap("worker: " + type(e).__name__)
    print(json.dumps(out, allow_nan=False))
