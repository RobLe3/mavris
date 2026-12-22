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
    for package, (repo, workflow, revision) in EXPECTED.items():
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
                and certificate["issuer"] == "https://token.actions.githubusercontent.com"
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
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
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
