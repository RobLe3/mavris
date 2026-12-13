# Private component and release review

MAVRIS has no approved original-code license yet. Apache-2.0 remains
a proposal. Contributor rights, owner authorization and independent
third-party review are prerequisites to redistribution. See the
[notices](../THIRD_PARTY_NOTICES.md) and [approval gates](qualification/definition-of-done.md).
The evidence generator does not grant release approval.

## Reproduce the local evidence

Use an isolated development environment installed from the reviewed
Mac arm64 runtime lock. Run from the trusted private checkout, not a
model directory. The script requires the pinned CycloneDX Python library
11.14.0, packaging 26.4, packageurl-python 0.17.6 and /usr/bin/xmllint.
It verifies approved wheel bytes before reading ZIP contents, does not
install those inputs and makes no registry calls. Supply the actual
private sdist and wheel directory, a **new** output directory under
ignored evidence/, and the directories containing all runtime and build
wheels. The example uses the local qualification layout:

    python3.12 -IB tests/test_release.py
    python3.12 -IB tests/package_contents.py evidence/build12
    python3.12 -IB scripts/release_evidence.py evidence/build12 \
        evidence/arm64-review evidence/runtime-wheels \
        evidence/build-wheels evidence/linux-aarch64
    (cd evidence/arm64-review && shasum -a 256 -c SHA256SUMS)

Do not run a manifest from an untrusted source. Keep inventories and
binary artifacts out of Git. The generated tree includes private review
copies of the installer inputs, but **not** the dependency wheels or a
complete offline installer. The app and sdist pins are specific to this
reviewed revision. Regenerate and review both on any release change.

## Scope and verification · f392e12

The private candidate remains 1.1.0.dev1. Relative to the 0a9b904
wheel, archive comparison found only two new attribution files and
the updated wheel RECORD. No application or scanner code changed.

| Profile directory | Top-level components including application where present | Dependency edges | Nested native file records |
|---|---:|---:|---:|
| macos-arm64 | 92 | 163 | 159 |
| linux-arm64 | 92 | 163 | 160 |
| build | 8 | 7 | 0 |

Each runtime inventory covers the application, 89 locked packages and
two data assets. The two profiles share many identical wheels. Build
dependencies are separate. The generator follows active environment
markers and extras, including the scanners extra, and rejects missing
or incompatible required dependencies. It checks component hashes,
native file hashes and dependency edges in SBOM.cdx.json and SBOM.cdx.xml
against the input graph. All three XML documents passed the bundled
CycloneDX 1.6 XSD using xmllint --nonet. JSON was checked for those
specific properties, not independently validated against JSON Schema.
All four negative and positive unit controls passed.

The 138 SHA256SUMS entries verified locally, including setup scripts,
locks, wheel, sdist, evidence, and notices. This is unsigned integrity
evidence, not proof of authenticity. This run's manifest digest was
`10a3402837b951a377c63c3fbfd5c975884b39dc8b8acb4336d6262972d802ac`.
New SBOM timestamps and serial numbers change the manifest.

* Wheel: `7bbf73a1981d329ae262115c2b2c272fcfb8e13b7fca3efb05c2b32d0a59293a`
* Source: `08a27c1b2a6ca34de371867f4bc98cd570d93f499b09f6cd74ee7a24d6ea7946`

## What still blocks redistribution

Each inventory.json maps package names and versions to the selected
wheel URL and digest, metadata declarations and classifiers, original
notice paths and content digests, native file paths and digests, and
review gaps. The private LICENSES/ output stores 114 distinct notice
contents by hash plus the named Radar asset notice. Those texts preserve
supplied attribution. Detection is by filename or wheel license directory;
a match is not a determination that every notice is present or sufficient.

* The modelaudit-picklescan and packageurl-python wheels declare MIT but
  no matching standalone notice was identified. Obtain or verify their
  corresponding texts independently. Do not copy a parent project's terms.
* The generator leaves declarations unresolved when a classifier or
  supplied text would need interpretation. That affects GGUF, Jinja2,
  pyasn1-modules, python-dateutil, s3fs, Safetensors, SciPy, pathspec and
  trove-classifiers. The presence of an identifiable primary license text
  does not settle bundled-library obligations. MAVRIS and the seed data
  also lack approved license expressions.
* Each runtime has 24 wheels with native file records. The YARA binding
  wheels contain different libcrypto filenames on the two targets; SciPy
  includes Fortran runtime files. File names do not prove an exact upstream
  version, vulnerability or license. Establish native build provenance,
  statically linked components, attribution and redistribution conditions.
* The SBOMs cover reviewed artifacts, not every system library, host tool,
  interpreter or future bundled runtime. No advisory database assessment
  was performed by this generator. No “zero vulnerabilities” conclusion
  follows. Windows and Intel artifacts require their own review.

The recorded Radar asset notice was checked byte-for-byte against the
locked wheel and its packaged copy. Independent verification of the
historical source revision and research-data redistribution review are
separate from that check.
