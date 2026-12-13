import hashlib, json, os, stat, subprocess, re, time
from pathlib import Path
import sys

if __package__:
    from . import host
else:
    import host

H = Path.home()
WEIGHTS = set("gguf safetensors pt pth ckpt pkl pickle onnx npy npz bin".split())
CODE = set("py js cjs mjs sh bash zsh dylib so rb ts lua command exe bat ps1".split())
SKIP = set(
    ".git .ssh .gnupg .aws .Trash node_modules .venv venv __pycache__ CloudStorage Mobile Documents".split()
) - {"Documents", "Mobile"}
SKIP.update(
    [
        "Mobile Documents",
        "Library",
        "Photos Library.photoslibrary",
        "System",
        "private",
        "dev",
        "proc",
        "Volumes",
        "Network",
        ".Spotlight-V100",
        "site-packages",
        "dist-packages",
        "__pypackages__",
        ".npm",
        ".cargo",
        ".rustup",
        ".pnpm-store",
        "Keychains",
        "Backups.backupdb",
        ".gradle",
        ".m2",
        ".Trashes",
    ]
)


def regular(p):
    st = p.lstat()
    if not stat.S_ISREG(st.st_mode) or getattr(st, "st_flags", 0) & 0x40000000:
        raise OSError("not local regular file")
    return st


def small(p, n=1048576):
    regular(p)
    with os.fdopen(os.open(p, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY), "rb") as f:
        return f.read(n)


def identify(p, name, explicit=False):
    h = small(p, 64)
    ext = name.suffix[1:].lower()
    if h.startswith(b"GGUF"):
        return "gguf"
    if h[8:9] == b"{" and 1 < int.from_bytes(h[:8], "little") < 100000000:
        return "safetensors"
    if h.startswith(b"\x93NUMPY"):
        return "numpy"
    if ext in ("bin", "pt", "pth", "ckpt", "pkl", "pickle", "npz") or not ext:
        if h.startswith(b"\x80") and h[1:2] in (b"\x02", b"\x03", b"\x04", b"\x05"):
            return "pickle"
        if h.startswith(b"PK\x03\x04") and ext:
            if ext == "bin":
                size = int.from_bytes(h[26:28], "little")
                entry = small(p, 30 + min(4096, size))[30:]
                if (
                    not entry.endswith((b"/data.pkl", b"/constants.pkl"))
                    and entry != b"data.pkl"
                    and not re.search("pytorch|adapter|model|weight", name.name, re.I)
                ):
                    return "unknown" if explicit else None
            return "numpy" if ext == "npz" else "pytorch_zip"
    if ext in ("gguf", "safetensors", "onnx"):
        return ext
    if (
        ext == "bin"
        and not explicit
        and not re.search("pytorch|adapter|model|weight", name.name, re.I)
    ):
        return None
    if ext in WEIGHTS or explicit:
        return "unknown"
    return None


def runtime():
    roots, config, _ = host.locations(H)
    local = host.local_check()
    for k in (
        "HF_HOME",
        "HF_HUB_CACHE",
        "HUGGINGFACE_HUB_CACHE",
        "TRANSFORMERS_CACHE",
        "OLLAMA_MODELS",
        "LLAMA_CACHE",
        "LM_STUDIO_MODELS_DIR",
        "MLX_HOME",
    ):
        if os.getenv(k):
            roots.append(Path(os.environ[k]).expanduser())
    for p in (
        H / ".lmstudio/settings.json",
        H / ".lmstudio/.internal/model-index-cache.json",
        H / ".lmstudio/.internal/settings.json",
        config / "opencode/opencode.json",
        config / "opencode/opencode.jsonc",
    ):
        if local(p) and p.is_file() and not p.is_symlink() and p.resolve() == p:
            yield p, False
            for x in re.findall(
                rb'"(?:downloadsFolder|rootAbsolutePath|models?Directory|models?Dir|modelPath|models?Folder|model_path|modelsPath)"\s*:\s*"(/[^"\n]+)"',
                small(p),
                re.I,
            ):
                roots.append(Path(os.fsdecode(x)))
    for p in roots:
        yield p, True


def resolve_lms(row, groups, index_rows):
    """Match only already discovered groups. An index is not permission to read paths."""
    rel = row.get("path")
    row.update(matched=False, local_packages=[], resolution="unresolved")
    if (
        not isinstance(rel, str)
        or not rel
        or Path(rel).is_absolute()
        or ".." in Path(rel).parts
    ):
        return
    suffix = {k for k in groups if k.endswith("/" + rel)}
    exact = set()
    virtuals = {}
    for entry in index_rows:
        key = entry.get("concreteModelDirAbsolutePath")
        parent = entry.get("containingDirAbsolutePath")
        if (
            not isinstance(key, str)
            or key not in groups
            or not isinstance(parent, str)
            or not parent.endswith("/" + rel)
        ):
            continue
        if entry.get("sourceDirectoryType") == "hub":
            virtuals[key] = parent
        if (
            row.get("modelKey")
            and entry.get("defaultIdentifier") == row["modelKey"]
            and entry.get("containingDirSubpath") == rel
            and entry.get("format") == row.get("format")
            and entry.get("sizeBytes") == row.get("sizeBytes")
        ):
            exact.add(key)
    candidates = exact or (suffix | set(virtuals))
    row["candidate_count"] = len(candidates)
    if len(candidates) != 1:
        if candidates:
            row["resolution"] = "ambiguous"
        return
    key = next(iter(candidates))
    row.update(
        matched=True,
        local_packages=[key],
        resolution="index_identity" if exact else "unique_path",
    )
    if key in virtuals:
        row["virtual"] = virtuals[key]


def discover(args, config, base):
    groups = {}
    notes = []
    errors = []
    inventory = []
    context = {}
    roots = []
    local = host.local_check()
    for p, isroot in runtime():
        if isroot:
            if not args.model:
                roots.append(p)
        else:
            st = regular(p)
            context[str(p)] = {
                "prefix_sha256": hashlib.sha256(small(p)).hexdigest(),
                "size": st.st_size,
                "modified_ns": st.st_mtime_ns,
                "changed_ns": st.st_ctime_ns,
            }
    requested = [args.model] if args.model else config["roots"] + args.root
    required = list(dict.fromkeys(Path(p).expanduser().absolute() for p in requested))
    if args.model:
        roots = required
    else:
        roots.extend(required)
        if not getattr(args, "quick", False):
            roots.append(H)
        else:
            notes.append(
                "quick scope: configured roots and application stores only, no home sweep"
            )
            roots = [x for x in roots if x != Path("/Users/Shared") or x in required]
        if args.all_local:
            roots += host.locations(H)[2]
        lms = H / ".lmstudio/bin/lms"
        if local(lms) and lms.is_file() and local(lms.resolve()):
            try:
                raw = subprocess.check_output(
                    [lms, "ls", "--json"],
                    timeout=25,
                    cwd=base,
                    stderr=subprocess.DEVNULL,
                    env={
                        "HOME": str(H),
                        "PATH": "/usr/bin:/bin"
                        if sys.platform == "linux"
                        else "/usr/bin:/bin:/opt/homebrew/bin",
                        "NO_COLOR": "1",
                    },
                )
                rows = json.loads(raw)
                for x in rows:
                    inventory.append(
                        {
                            k: x[k]
                            for k in ("modelKey", "type", "format", "sizeBytes", "path")
                            if k in x
                        }
                    )
                    for k in ("path", "modelPath", "directory"):
                        if (
                            isinstance(x.get(k), str)
                            and x[k].startswith("/")
                            and Path(x[k]).is_relative_to(H)
                        ):
                            roots.append(Path(x[k]))
            except Exception:
                errors.append("LM Studio CLI inventory unavailable")
    visited = set()
    blobs = set()
    pending = []

    def add(key, p, real, fmt, expected=None):
        groups.setdefault(str(key), {})[str(p)] = dict(
            path=str(p), physical=str(real), format=fmt, manifest_digest=expected
        )

    def target(p):
        if not p.is_symlink():
            return p
        if "snapshots" not in p.parts:
            raise OSError("link excluded")
        boundary = next(d.parent for d in p.parents if d.name == "snapshots") / "blobs"
        q = p.resolve(strict=True)
        if (
            not local(q)
            or q.parent != boundary
            or not re.fullmatch("[0-9a-f]{40,64}", q.name)
        ):
            raise OSError("link outside cache")
        return q

    mount_gaps = set()

    def directory(d, names, only=None):
        package_dir = (
            "config.json" in names
            or "tokenizer_config.json" in names
            or "snapshots" in d.parts
            or any(x.endswith(".index.json") for x in names)
        )
        files = []
        extras = []
        indices = []
        for n in names:
            ext = n.rpartition(".")[-1].lower() if "." in n else ""
            if (
                ext
                and ext not in WEIGHTS
                and ext not in CODE
                and ext
                not in (
                    "json",
                    "jinja",
                    "jinja2",
                    "yaml",
                    "yml",
                    "toml",
                    "model",
                    "tiktoken",
                    "partial",
                    "incomplete",
                    "download",
                )
                and not only
                and "manifests" not in d.parts
            ):
                continue
            p = d / n
            if not local(p):
                mount_gaps.add(d)
                errors.append(str(p) + " unverified mount")
                continue
            if (
                "manifests" in d.parts
                and (
                    next(x for x in d.parents if x.name == "manifests")
                    if d.name != "manifests"
                    else d
                )
                .parent.joinpath("blobs")
                .is_dir()
            ):
                add(p, p, p, "manifest")
                try:
                    doc = json.loads(small(p))
                    root = next(x for x in p.parents if x.name == "manifests").parent
                    for layer in [doc["config"]] + doc["layers"]:
                        digest = layer["digest"]
                        if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
                            raise ValueError()
                        b = root / "blobs" / digest.replace(":", "-")
                        if not local(b) or b.parent.resolve() != b.parent:
                            raise ValueError("unverified blob location")
                        blobs.add(b)
                        media = layer.get("mediaType", "")
                        role = None
                        if media in (
                            "application/vnd.docker.container.image.v1+json",
                            "application/vnd.oci.image.config.v1+json",
                        ):
                            role = "config"
                        elif media.startswith("application/vnd.ollama.image."):
                            role = media.removeprefix("application/vnd.ollama.image.")
                        fmt = identify(b, b, True)
                        if role in (
                            "template",
                            "prompt",
                            "system",
                            "params",
                            "license",
                            "messages",
                            "config",
                        ):
                            if fmt == "unknown":
                                fmt = "text"
                            else:
                                errors.append(
                                    str(p)
                                    + " manifest role conflicts with file signature"
                                )
                                role = None
                        prior = groups[str(p)].get(str(b))
                        if prior and prior.get("ollama_role") != role:
                            raise ValueError("conflicting roles")
                        add(p, b, b, fmt, digest[7:])
                        if role in (
                            "template",
                            "prompt",
                            "system",
                            "params",
                            "license",
                            "messages",
                            "config",
                        ):
                            groups[str(p)][str(b)]["ollama_role"] = role
                except Exception:
                    errors.append(str(p) + " manifest missing/invalid")
                    add(p, p, p, "unknown")
                continue
            if (
                d.name == "blobs"
                and not only
                and (
                    "hub" in d.parts
                    or d.parent.name.startswith("models--")
                    or ".ollama" in d.parts
                    or (d.parent / "manifests").is_dir()
                )
            ):
                pending.append(p)
                continue
            if (
                ext in CODE
                or ext
                in (
                    "json",
                    "jinja",
                    "jinja2",
                    "yaml",
                    "yml",
                    "toml",
                    "model",
                    "tiktoken",
                )
                or n == "Modelfile"
            ):
                if not (
                    p == only
                    or package_dir
                    or re.search(
                        r"^(?:tokenizer|model|adapter|generation|chat_template|special_tokens|added_tokens|quantization|hf_quant|configuration|modeling|processing|modelfile)",
                        n,
                        re.I,
                    )
                    or ext in ("jinja", "jinja2")
                ):
                    continue
                if n.endswith(".index.json"):
                    indices.append(n)
                extras.append(
                    (
                        p,
                        "source"
                        if ext in CODE
                        else "index"
                        if n.endswith(".index.json")
                        else "text"
                        if ext not in ("model", "tiktoken")
                        else "unknown",
                    )
                )
                continue
            partial = ext in ("partial", "incomplete", "download") and (
                p == only
                or Path(p.stem).suffix[1:].lower() in WEIGHTS
                or "model" in str(d).lower()
                or "hub" in d.parts
            )
            if (
                ext not in WEIGHTS
                and (
                    ext
                    or not (
                        only
                        or any(
                            x.lower()
                            in ("models", "model", "mlx", "llama.cpp", "weights")
                            for x in d.parts
                        )
                        or "snapshots" in d.parts
                        or "cache" in d.parts
                        or args.model
                        or any(d.is_relative_to(r) for r in required)
                    )
                )
                and p != only
                and not partial
            ):
                continue
            try:
                real = target(p)
                fmt = identify(real, p, p == only or partial)
                if fmt:
                    files.append((p, real, fmt))
            except (OSError, RuntimeError, StopIteration):
                if ext in WEIGHTS or p == only or partial:
                    files.append((p, p, "unknown"))
                else:
                    notes.append(str(p) + " unreadable or excluded link")
        if only:
            for p, fmt in extras:
                if p == only:
                    try:
                        q = target(p)
                    except (OSError, ValueError, RuntimeError, StopIteration):
                        q = p
                        fmt = "unknown"
                    add(p, p, q, fmt)
                    return
        # An index can own only nested shards, or an unfinished download
        # can contain no weights yet. Keep its configuration and templates.
        indexed = not only and any(
            n.endswith((".safetensors.index.json", ".bin.index.json")) for n in indices
        )
        if not files and not indexed:
            return
        td = d / "additional_chat_templates"
        inaccessible_templates = False
        try:
            st = td.lstat() if local(td) else None
            if st is None:
                mount_gaps.add(d)
                errors.append(str(td) + " unverified template mount")
            elif (
                not stat.S_ISDIR(st.st_mode)
                or st.st_dev != d.stat().st_dev
                or getattr(st, "st_flags", 0) & 0x40000000
            ):
                inaccessible_templates = True
            else:
                for x in td.iterdir():
                    if x.suffix in (".jinja", ".jinja2", ".json"):
                        if local(x):
                            extras.append((x, "text"))
                        else:
                            mount_gaps.add(d)
                            errors.append(str(x) + " unverified template mount")
        except FileNotFoundError:
            pass
        except OSError:
            inaccessible_templates = True
        keys = {d} if indexed else set()
        for p, q, fmt in files:
            # Partial downloads are standalone evidence, not installed shards.
            if p.suffix.lower() in (".partial", ".download", ".incomplete"):
                if not only or p == only:
                    add(p, p, q, fmt)
                continue
            if only and only.suffix.lower() in (".partial", ".download", ".incomplete"):
                continue
            if (
                only
                and p != only
                and fmt == "safetensors"
                and only.suffix != ".safetensors"
            ):
                continue
            key = (
                d
                if fmt == "safetensors" or (indices and p.suffix == ".bin")
                else d / re.sub(r"-\d{5}-of-\d{5}", "", p.name)
            )
            if (
                only
                and p != only
                and key != d
                and key.name != re.sub(r"-\d{5}-of-\d{5}", "", only.name)
            ):
                continue
            keys.add(key)
            add(key, p, q, fmt)
        for key in keys:
            if inaccessible_templates:
                add(key, td, td, "unknown")
            for p, fmt in extras:
                try:
                    q = target(p)
                except Exception:
                    q = p
                    fmt = "unknown"
                add(key, p, q, fmt)

    scanned = 0
    last = time.monotonic()
    for root in dict.fromkeys(roots):
        # A skipped fallback location is a note. An explicitly requested
        # location that could not be inspected invalidates run coverage.
        unavailable = errors if root in required else notes
        try:
            if (
                not local(root)
                or not root.is_absolute()
                or (
                    root.resolve() != root
                    and not (
                        args.model
                        and root.is_symlink()
                        and root.parent.resolve() == root.parent
                        and target(root).is_file()
                    )
                )
                or any(
                    x in root.parts
                    for x in ("CloudStorage", "Mobile Documents", "Network", "System")
                )
            ):
                unavailable.append(str(root) + " excluded root")
                continue
            if sys.platform == "darwin" and str(root).startswith("/Volumes/"):
                mounts = subprocess.check_output(
                    ["/sbin/mount"], text=True, timeout=5
                ).splitlines()
                if not any(
                    " on /Volumes/" + root.parts[2] + " (" in line
                    and "local" in line.split(" (")[-1].split(", ")
                    for line in mounts
                ):
                    errors.append(str(root) + " excluded: volume not verified local")
                    continue
            if not root.exists():
                unavailable.append(str(root) + " missing")
                continue
            if hasattr(os, "ST_LOCAL") and not os.statvfs(root).f_flag & os.ST_LOCAL:
                unavailable.append(str(root) + " nonlocal")
                continue
            if root.is_file():
                directory(
                    root.parent,
                    [root.name]
                    if root.suffix.lower()
                    in (".json", ".jinja", ".jinja2", ".yaml", ".yml", ".toml")
                    or root.suffix.lower()[1:] in CODE
                    or root.name == "Modelfile"
                    else os.listdir(root.parent),
                    root,
                )
                continue
            dev = root.stat().st_dev
            for name, dirs, names in os.walk(
                root, onerror=lambda e: errors.append(str(e.filename) + " inaccessible")
            ):
                scanned += 1
                if time.monotonic() - last > 15:
                    print(
                        f"Discovery: {scanned} directories, {len(groups)} candidate packages",
                        flush=True,
                    )
                    last = time.monotonic()
                d = Path(name)
                if d in visited:
                    dirs.clear()
                    continue
                if d == root:
                    visited.add(root)
                for n in dirs.copy():
                    p = d / n
                    try:
                        if not local(p):
                            raise OSError("unverified mount")
                        st = p.lstat()
                        skip = (
                            n in SKIP
                            or (n == ".no_exist" and d.name.startswith("models--"))
                            or p
                            in (
                                H / ".lmstudio/.internal/prompt-cache",
                                H / ".cache/uv",
                                H / ".astropy/cache",
                                H / ".cache/pip",
                            )
                            or p == base
                            or stat.S_ISLNK(st.st_mode)
                            or st.st_dev != dev
                            or getattr(st, "st_flags", 0) & 0x40000000
                        )
                    except OSError:
                        errors.append(str(p) + " inaccessible")
                        skip = True
                    if skip:
                        dirs.remove(n)
                        notes.append(str(p))
                directory(d, names)
        except Exception as e:
            errors.append(str(root) + " " + type(e).__name__)
    owned = {}
    # Associate only already discovered descendants. An index cannot request arbitrary reads.
    for key, items in list(groups.items()):
        if not any(a["format"] == "index" for a in items.values()):
            continue
        for a in list(items.values()):
            if a["format"] != "index":
                continue
            try:
                raw = small(Path(a["physical"]), 2 << 20)
                refs = json.loads(raw)["weight_map"]
                if not isinstance(refs, dict):
                    continue
                for rel in set(refs.values()):
                    if (
                        not isinstance(rel, str)
                        or "/" not in rel
                        or any(part in ("", ".", "..") for part in rel.split("/"))
                    ):
                        continue
                    sub = Path(a["path"]).parent / rel
                    batch = groups.get(str(sub.parent), {})
                    if str(sub) in batch:
                        items[str(sub)] = batch[str(sub)].copy()
                        owned.setdefault(str(sub.parent), set()).add(key)
            except Exception:
                continue
    # Suppress only bare shard groups wholly represented by one parent.
    # Preserve independent packages and every physical location in the parent.
    for child, parents in owned.items():
        batch = groups[child]
        if all(a["format"] == "safetensors" for a in batch.values()) and any(
            parent != child and batch.keys() <= groups[parent].keys()
            for parent in parents
        ):
            del groups[child]
    index_rows = []
    if inventory:
        try:
            if not local(H / ".lmstudio/.internal/model-index-cache.json"):
                raise OSError("unverified index location")
            index = json.loads(
                small(H / ".lmstudio/.internal/model-index-cache.json", 8 << 20)
            )
            index_rows = [x for x in index["models"] if isinstance(x, dict)]
        except (OSError, ValueError, TypeError, KeyError):
            notes.append("LM Studio virtual index not available")
    for row in inventory:
        resolve_lms(row, groups, index_rows)
        if not row["matched"]:
            errors.append(
                "LM Studio entry unresolved or ambiguous: " + str(row.get("path", ""))
            )
    used = {x["physical"] for g in groups.values() for x in g.values()}
    for p in pending:
        if (
            p not in blobs
            and str(p) not in used
            and ("models" in str(p) or "hub" in p.parts)
        ):
            try:
                fmt = identify(
                    p, p, p.suffix.lower() in (".partial", ".incomplete", ".download")
                )
                if fmt:
                    add(p, p, p, fmt)
                else:
                    notes.append(str(p) + " unassociated blob")
            except OSError:
                errors.append(str(p))
    # Keep excluded locations out of all file-reading stages, but do not
    # let a package inherit a PASS when its sidecars could not be inspected.
    if mount_gaps:
        for batch in groups.values():
            for item in batch.values():
                if Path(item["path"]).parent in mount_gaps:
                    item["mount_gap"] = True
    return {k: list(v.values()) for k, v in groups.items()}, dict(
        roots=list(dict.fromkeys(map(str, roots))),
        directories=scanned,
        excluded=notes,
        errors=errors,
        lms=inventory,
        runtime=context,
    )
