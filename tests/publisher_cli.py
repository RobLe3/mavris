"""Offline Mac release check. Supply independently obtained PyPI provenance and trust roots."""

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

# Publication evidence gaps for this lock only. A new review is required
# when the lock changes; never treat an attempted verification as a pass.
NATIVE_GAPS = {
    name: "NO_PYPI_RECORD_AT_REVIEW"
    for name in ("safetensors", "protobuf", "pydantic-core", "pyyaml", "grpcio", "cffi")
}
NATIVE_GAPS["google-crc32c"] = "UNSUPPORTED_PUBLISHER_TYPE"


def bundle(path):
    require(
        not path.is_symlink() and path.is_file() and path.stat().st_size <= 1 << 20,
        "Unsafe provenance file",
    )
    doc = json.loads(path.read_bytes(), object_pairs_hook=unique_keys)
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
    wheels = {
        filename.split("-")[0].replace("_", "-"): (filename, sha)
        for filename, sha, _ in pins(LOCKS["darwin"])
    }
    results = {}
    expected = EXPECTED.copy()
    if args.native:
        require(
            LOCKS["darwin"][1]
            == "f7f04a394af8f261bf1b3fac7ca69a25aad4004e29f17d782d778198b877f664"
            and LOCKS["darwin"][3]
            == "e911df71941e52ea45543396b95dd637e335e1217e944851d3b44edcbb38a787",
            "Recheck publication gaps against new Mac lock and sources",
        )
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
            results[key] = dict(wheel=name, sha256=sha, status=reason)
    for package, (repo, workflow, revision) in expected.items():
        name, sha = wheels[package]
        wheel = args.wheels / name
        require(
            not wheel.is_symlink() and wheel.is_file() and digest(wheel) == sha,
            "Wheel differs from approved lock",
        )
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
                and statement["subject"] == [dict(name=name, digest={"sha256": sha})],
                "Signed subject mismatch",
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
        results[package] = dict(
            wheel=name, sha256=sha, signer=identity, source_revision=revision
        )
        if args.native:
            results[package]["status"] = "VERIFIED_PUBLICATION"
    if args.native:
        print(
            f"Publication records only: {len(expected)} verified; {len(NATIVE_GAPS)} unverified. Not release approval.",
            file=sys.stderr,
        )
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument(
        "--native",
        action="store_true",
        help="Include every platform-specific Mac wheel, reporting unverified entries separately",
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
