"""Offline wheel publication check on a Mac. Supply independently obtained PyPI provenance and trust roots."""

import argparse
import base64
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from setup import LOCKS, digest, pins, require
from advisories import unique_keys

PREDICATE = "https://docs.pypi.org/attestations/publish/v1"
PROMPTFOO = (
    "promptfoo/modelaudit",
    "release-please.yml@refs/heads/main",
    "aaad67c694abd203dc678f7b84212634da48d345",
)
# Never select the expected signer from the untrusted envelope.
EXPECTED = {
    "yara-python": (
        "VirusTotal/yara-python",
        "publish-to-pypi.yml@refs/tags/v4.5.4",
        "74920b6da9a70a162b3bdc41b30e4af02e5c7dff",
    ),
    "gguf-radar": (
        "Root0ne/gguf-radar",
        "release.yml@refs/tags/v0.2.0",
        "d3043062b1385ec7bc8ea78a8de8a4d23416a931",
    ),
    "scipy": (
        "scipy/scipy-release",
        "wheels.yml@refs/heads/maintenance/1.18.x",
        "f2dbbd50e96f2e0b78024ef271dd072a4a0636c6",
    ),
    "cryptography": (
        "pyca/cryptography",
        "pypi-publish.yml@refs/heads/main",
        "7004813b5d1f573103c5357128c6443fbf49e861",
    ),
    "modelaudit": PROMPTFOO,
    "modelaudit-picklescan": PROMPTFOO,
}

# Separate release review, not trust inferred from PyPI response fields.
NATIVE_SIGNERS = {
    "aiohttp": (
        "aio-libs/aiohttp",
        "ci-cd.yml@refs/tags/v3.14.5",
        "f17c631bddcfd4ec712342db28f1d3381a3fec71",
    ),
    "charset-normalizer": (
        "jawah/charset_normalizer",
        "cd.yml@refs/tags/3.5.3",
        "0b45fe26ec06006533c4b038fe239a01957e9d71",
    ),
    "frozenlist": (
        "aio-libs/frozenlist",
        "ci-cd.yml@refs/tags/v1.8.0",
        "48324affeecc2fff8f84f38368f720426c0354cf",
    ),
    "hf-xet": (
        "huggingface/xet-core",
        "release.yml@refs/heads/main",
        "3ff166d55c89838e4600715e9c304f4d0f42cacf",
    ),
    "markupsafe": (
        "pallets/markupsafe",
        "publish.yaml@refs/tags/3.0.4",
        "ece26078ec168ebac69f02877238e68d4b376c91",
    ),
    "ml-dtypes": (
        "jax-ml/ml_dtypes",
        "wheels.yml@refs/tags/v0.7.0",
        "cdf3a65e61de720c7da08df451894c8cbfdfd2ac",
    ),
    "msgpack": (
        "msgpack/msgpack-python",
        "wheel.yml@refs/tags/v1.2.4",
        "a284599c6e2ddb71459f3457a846022d3774ac30",
    ),
    "multidict": (
        "aio-libs/multidict",
        "ci-cd.yml@refs/tags/v7.2.1",
        "f50870cb46f0146579a1b9d69eeb3f57776eee63",
    ),
    "numpy": (
        "numpy/numpy-release",
        "wheels.yml@refs/heads/maintenance/2.5.x",
        "ef53c697b0dc7898c38b077844ed30ee69dedf5c",
    ),
    "onnx": (
        "onnx/onnx",
        "create_release.yml@refs/heads/rel-1.23.2",
        "e1ac8e74b620bbdc7ba07f0440806bd93f651a28",
    ),
    "propcache": (
        "aio-libs/propcache",
        "ci-cd.yml@refs/tags/v0.5.4",
        "cc9882f95c6aadbfe7b88898e3f0230e4a38341a",
    ),
    "wrapt": (
        "GrahamDumpleton/wrapt",
        "build-test-release.yml@refs/tags/2.5.2",
        "c82d75db55f9d10cc5b4ba7ba6d267780fcacedd",
    ),
    "yarl": (
        "aio-libs/yarl",
        "ci-cd.yml@refs/tags/v1.25.1",
        "604eb6da83267f4e8faf1512ffeabc23df10052e",
    ),
}

# Publication evidence gaps for these reviewed locks only. A new review is required
# when the lock changes; never treat an attempted verification as a pass.
NATIVE_GAPS = {
    name: "NO_PYPI_RECORD_AT_REVIEW"
    for name in ("safetensors", "protobuf", "pydantic-core", "pyyaml", "grpcio", "cffi")
}
NATIVE_GAPS["google-crc32c"] = "UNSUPPORTED_PUBLISHER_TYPE"


# Require a fresh review when either the approved wheel bytes or their URLs change.
REVIEWED = {
    "macos-arm64": (
        "f7f04a394af8f261bf1b3fac7ca69a25aad4004e29f17d782d778198b877f664",
        "e911df71941e52ea45543396b95dd637e335e1217e944851d3b44edcbb38a787",
    ),
    "linux-arm64": (
        "d8728fd72a514f1803140808f9647720582d2385ac8e5aff795fae4d5d9a3ac8",
        "9fc0302eec7d1d8df716c465b7ac5093530f288de72b39c6e21d9bd48eb3ad09",
    ),
    "linux-x86_64": (
        "cd9b96de16b6141252867c9cdcde5faca254d0215463a1580de872bb0092e5a3",
        "dfeb2773c9d408b8cf32bf61096e30a75e2f11297dcb7e9ecf0c82225add3b61",
    ),
    "windows-x86_64": (
        "5eee28dd64c551ff88d815bb422375b14bbbb8dd99ddbc767768f91a1090762c",
        "60f26f5651a3864bf0ce33ffae8df439544f3b3559951a2903e116d4eeb7ef56",
    ),
}


# Retain the original signed subject and the exact lock name separately.
# These two known differences never count as exact filename matches.
REORDERED = {
    "linux-arm64": "yara_python-4.5.4-cp312-cp312-manylinux2014_aarch64.manylinux_2_17_aarch64.whl",
    "linux-x86_64": "yara_python-4.5.4-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.whl",
}


def signed_name(target, package, locked):
    if package != "yara-python" or target not in REORDERED:
        return locked
    from packaging.utils import parse_wheel_filename

    original = REORDERED[target]
    prefix, tags = original.removesuffix(".whl").rsplit("-", 1)
    first, second = tags.split(".")
    require(
        locked == f"{prefix}-{second}.{first}.whl"
        and parse_wheel_filename(locked) == parse_wheel_filename(original),
        "Recheck YARA platform tags",
    )
    return original


def profile(target):
    if target in ("macos-arm64", "linux-arm64"):
        selected = LOCKS["darwin" if target == "macos-arm64" else "linux"]
    else:
        from release_evidence import CANDIDATES

        selected = CANDIDATES[target]
    require(
        (selected[1], selected[3]) == REVIEWED[target],
        "Recheck publication gaps against new lock and sources",
    )
    return selected


def record(path):
    require(
        not path.is_symlink() and path.is_file() and path.stat().st_size <= 1 << 20,
        "Unsafe provenance file",
    )
    return json.loads(path.read_bytes(), object_pairs_hook=unique_keys)


def check_gap(folder, package, name, sha, reason):
    """Check that the dated observation concerns this file. Never grant trust."""
    path = folder / (package + ".json")
    if reason == "NO_PYPI_RECORD_AT_REVIEW":
        response = path.with_suffix(".json.response")
        require(
            not path.exists() and not path.is_symlink(),
            "Reassess available publication",
        )
        require(
            record(response) == {"message": "No provenance available for " + name},
            "Unmatched missing-record response",
        )
        return
    require(reason == "UNSUPPORTED_PUBLISHER_TYPE", "Unknown publication gap")
    (group,) = record(path)["attestation_bundles"]
    (entry,) = group["attestations"]
    statement = json.loads(
        base64.b64decode(entry["envelope"]["statement"], validate=True),
        object_pairs_hook=unique_keys,
    )
    require(
        group["publisher"]["kind"] == "Google"
        and statement["subject"] == [dict(name=name, digest={"sha256": sha})],
        "Reassess unsupported publisher",
    )


def bundle(path):
    doc = record(path)
    (group,) = doc["attestation_bundles"]
    (attestation,) = group["attestations"]
    require(
        doc["version"] == attestation["version"] == 1, "Unsupported provenance schema"
    )
    material = attestation["verification_material"]
    envelope = attestation["envelope"]
    # Repackage the original signed bytes without decoding the statement.
    return dict(
        mediaType="application/vnd.dev.sigstore.bundle.v0.3+json",
        verificationMaterial=dict(
            certificate=dict(rawBytes=material["certificate"]),
            tlogEntries=material["transparency_entries"],
        ),
        dsseEnvelope=dict(
            payloadType="application/vnd.in-toto+json",
            payload=envelope["statement"],
            signatures=[dict(sig=envelope["signature"])],
        ),
    )


def check(args, folder):
    require(
        sys.platform == "darwin"
        and args.gh.is_absolute()
        and digest(args.gh) == args.gh_sha256,
        "Expected reviewed Mac gh",
    )
    require(digest(args.root) == args.root_sha256, "Unexpected trust root")
    selected = profile(args.target or "macos-arm64")
    wheels = {
        filename.split("-")[0].replace("_", "-"): (filename, sha)
        for filename, sha, _ in pins(selected)
    }
    results = {}
    expected = EXPECTED.copy()
    expanded = args.native or args.target is not None
    if args.yara_source:
        expected = {"yara-python": EXPECTED["yara-python"]}
        wheels = {
            "yara-python": (
                "yara_python-4.5.4.tar.gz",
                "4c682170f3d5cb3a73aa1bd0dc9ab1c0957437b937b7a83ff6d7ffd366415b9c",
            )
        }
    if expanded:
        expected.update(NATIVE_SIGNERS)
        platform_wheels = {
            key for key, (name, _) in wheels.items() if not name.endswith("-any.whl")
        }
        require(
            platform_wheels
            == (expected.keys() - {"gguf-radar", "modelaudit"}) | NATIVE_GAPS.keys()
            and expected.keys().isdisjoint(NATIVE_GAPS),
            "Review changed platform wheel coverage",
        )
        for key, reason in NATIVE_GAPS.items():
            name, sha = wheels[key]
            wheel = args.wheels / name
            require(
                not wheel.is_symlink() and wheel.is_file() and digest(wheel) == sha,
                "Unverified wheel differs from lock",
            )
            check_gap(args.provenance, key, name, sha, reason)
            results[key] = dict(wheel=name, sha256=sha, status=reason)
    for package, (repo, workflow, revision) in expected.items():
        name, sha = wheels[package]
        root = (
            args.portable_wheels
            if name.endswith("-any.whl") and args.portable_wheels
            else args.wheels
        )
        wheel = root / name
        require(
            not wheel.is_symlink() and wheel.is_file() and digest(wheel) == sha,
            "Artifact differs from approved digest",
        )
        subject = signed_name(args.target, package, name)
        identity = f"https://github.com/{repo}/.github/workflows/{workflow}"
        data = bundle(args.provenance / (package + ".json"))
        local = folder / "bundle.json"
        local.write_text(json.dumps(data))
        command = [
            "/usr/bin/sandbox-exec",
            "-p",
            "(version 1)(allow default)(deny network*)",
            args.gh,
            "attestation",
            "verify",
            wheel.resolve(),
            "--repo",
            repo,
            "--custom-trusted-root",
            args.root.resolve(),
            "--bundle",
            local,
            "--predicate-type",
            PREDICATE,
            "--source-digest",
            revision,
            "--format",
            "json",
            "--cert-identity",
        ]

        def run(signer):
            return subprocess.run(
                [*command, signer],
                cwd=folder,
                timeout=30,
                capture_output=True,
                env={
                    "HOME": str(folder),
                    "PATH": "/usr/bin:/bin",
                    "GH_NO_UPDATE_NOTIFIER": "1",
                },
                stdin=subprocess.DEVNULL,
            )

        def positive():
            result = run(identity)
            require(result.returncode == 0, "Publisher verification failed: " + package)
            (row,) = json.loads(result.stdout, object_pairs_hook=unique_keys)
            verified = row["verificationResult"]
            certificate = verified["signature"]["certificate"]
            require(
                certificate["subjectAlternativeName"] == identity
                and certificate["issuer"]
                == "https://token.actions.githubusercontent.com"
                and certificate["sourceRepositoryURI"] == "https://github.com/" + repo
                and certificate["sourceRepositoryDigest"] == revision,
                "Unexpected certificate claims",
            )
            statement = verified["statement"]
            require(
                statement["predicateType"] == PREDICATE
                and statement["subject"]
                == [dict(name=subject, digest={"sha256": sha})],
                "Signed subject mismatch: " + package,
            )
            require(
                any(t["type"] == "Tlog" for t in verified["verifiedTimestamps"]),
                "Missing transparency log evidence",
            )

        positive()
        require(
            run(identity + "-other").returncode == 1,
            "Unexpected identity control result",
        )
        signature = data["dsseEnvelope"]["signatures"][0]
        original = signature["sig"]
        altered = bytearray(base64.b64decode(original, validate=True))
        altered[-1] ^= 1
        signature["sig"] = base64.b64encode(altered).decode()
        local.write_text(json.dumps(data))
        require(run(identity).returncode == 1, "Unexpected signature control result")
        signature["sig"] = original
        local.write_text(json.dumps(data))
        positive()
        results[package] = dict(sha256=sha, signer=identity, source_revision=revision)
        results[package]["source_archive" if args.yara_source else "wheel"] = name
        if expanded:
            results[package]["status"] = "VERIFIED_PUBLICATION"
            if subject != name:
                results[package].update(
                    status="VERIFIED_DIGEST_TAG_ORDER_DIFFERS", signed_name=subject
                )
    if expanded:
        differences = sum("signed_name" in item for item in results.values())
        print(
            f"Publication records only: {len(expected) - differences} exact; {differences} digest with reordered tags; {len(NATIVE_GAPS)} unverified. Not release approval.",
            file=sys.stderr,
        )
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument(
        "--target",
        choices=sorted(REVIEWED),
        help="Review platform wheels plus both portable scanners, without running target code",
    )
    parser.add_argument(
        "--portable-wheels",
        type=Path,
        help="Separate directory for GGUF Radar and ModelAudit",
    )
    scope.add_argument(
        "--native",
        action="store_true",
        help="Include every platform-specific Mac wheel, reporting unverified entries separately",
    )
    scope.add_argument(
        "--yara-source",
        action="store_true",
        help="Verify only the reviewed yara-python source archive in --wheels; never build it",
    )
    for name in ("gh", "root", "wheels", "provenance"):
        parser.add_argument("--" + name, required=True, type=Path)
    for name in ("gh", "root"):
        parser.add_argument("--" + name + "-sha256", required=True)
    with tempfile.TemporaryDirectory() as tmp:
        print(
            json.dumps(
                check(parser.parse_args(), Path(tmp).resolve()),
                indent=2,
                sort_keys=True,
            )
        )
