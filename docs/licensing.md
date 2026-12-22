# Source licensing and binary release review

On 21 December 2026 the owner confirmed rights and approved [Apache-2.0](../LICENSE)
for original MAVRIS code only. Separate third-party rights and binary
redistribution checks remain open. See the
[notices](../THIRD_PARTY_NOTICES.md) and [approval gates](qualification/definition-of-done.md).
The evidence generator does not grant release approval.

## Reproduce the local evidence

Use an isolated development environment installed from the reviewed
Mac arm64 runtime lock. Run from the trusted source checkout, not a
model directory. The script requires the pinned CycloneDX Python library
11.14.0, packaging 26.4, packageurl-python 0.17.6 and /usr/bin/xmllint.
It verifies approved wheel bytes before reading ZIP contents, does not
install those inputs and makes no registry calls. Supply the actual
private sdist and wheel directory, a **new** output directory under
ignored evidence/, and the directories containing all runtime and build
wheels. The example uses the local qualification layout:

    python3.12 -IB tests/test_release.py
    python3.12 -IB tests/package_contents.py evidence/build13
    python3.12 -IB scripts/release_evidence.py evidence/build13 \
        evidence/review13 evidence/runtime-wheels \
        evidence/build-wheels evidence/linux-aarch64
    (cd evidence/review13 && shasum -a 256 -c SHA256SUMS)

Do not run a manifest from an untrusted source. Keep inventories and
binary artifacts out of Git. The generated tree includes private review
copies of the installer inputs, but **not** the dependency wheels or a
complete offline installer. The app and sdist pins are specific to this
reviewed revision. Regenerate and review both on any release change.

## Scope and verification · c4942a2

The private candidate remains 1.1.0.dev1. Relative to the 939cde6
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

## Review gaps at c4942a2 (see subsequent review below)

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

## Dependency advisory review · 13 December 2026

**Release hold:** The Python package comparison returned no version matches,
but the YARA wheels contain native OpenSSL version markers that warrant
separate review. Do not equate the two results. No dependency, model or
audit history was modified to conduct the review.

### Local comparison · 4af7452

The public [OSV PyPI export](https://google.github.io/osv.dev/data/)
was downloaded as one archive, not queried with an inventory. Snapshot:
13 December 2026 10:48:41 UTC, generation 1797158921409081,
SHA-256 `dbb5d8cad9bf892a8b790ed74e616af16b0b8eabd95b6fa21646a0995905eeb2`.
The live URL changes; use the retained snapshot to reproduce this run.
Approve each replacement digest explicitly. A locally recorded hash pins
bytes for repeatability; it is not a publisher signature.

    python3.12 -IB tests/test_advisories.py
    python3.12 -IB scripts/advisories.py evidence/advisories/pypi.zip \
      --sha256 dbb5d8cad9bf892a8b790ed74e616af16b0b8eabd95b6fa21646a0995905eeb2

Use the locked development venv. This release utility, not the model
auditor, returns 20 for a match, 30 for unresolved release comparisons,
0 for neither, and nonzero on invalid input. It accepts a bounded local
archive, never extracts members and does not fetch advisory links.
It compares explicit affected versions and PyPI ecosystem intervals
using packaging.version and [OSV event ordering](https://ossf.github.io/osv-schema/#evaluation).
Commit ranges are not Python versions. The initial comparison flagged
three advisory records for unsorted branches. Sorting by version, not JSON
order, resolved PYSEC-2026-1428, PYSEC-2023-192 and PYSEC-2023-212.
Five controls passed including positive matches and boundary cases.

Across the Mac runtime, build and three candidate runtime locks:
97 distinct package/version pairs; 27,278 archive records, 646 withdrawn.
27 pairs had relevant active records; 473 affected-package entries were
outside the pinned versions, zero matched and zero remained ambiguous.
**70 pairs had no active record in this snapshot.** This does not test
native linkage, build flags, unreported issues or vulnerability reachability.

### Bundled native libraries

    python3.12 -IB scripts/crypto_markers.py evidence/runtime-wheels evidence/linux-aarch64

The helper checked pinned wheel hashes and searched 159 Mac and 160 Linux
native members for bounded version strings without loading them. Observed
member digests matched the respective inventory. Both cryptography wheels
showed an OpenSSL 4.1.1 marker. In yara-python 4.5.4:

* Mac ARM64: libcrypto.3.dylib reported a 3.5.0 marker. Installed extension
  and library bytes matched the pinned wheel. Static load-command inspection
  identified the extension's loader-relative dependency on this library.
* Linux ARM64: the bundled libcrypto shared object reported 1.1.1w. The
  [OpenSSL support policy](https://openssl-library.org/policies/releasestrat/)
  excludes 1.1.1 from standard support. No extended support was established.

For example, both markers fall within versions listed for
[CVE-2026-22795](https://openssl-library.org/news/secadv/20260127.txt).
That advisory concerns PKCS#12 processing. The observed strings alone do
not prove the patch state, exposure through MAVRIS, exploitation or an
incident. Obtain upstream binary provenance and evaluate an approved
replacement or documented applicability before redistribution. At review
time [PyPI](https://pypi.org/project/yara-python/) returned 4.5.4; a
[repository tag](https://github.com/VirusTotal/yara-python/releases/tag/v4.5.5)
is not an approved replacement wheel. No source fallback or change to
the deployed baseline was made.

### Updated notices and private artifacts · ad0c481

This supersedes the earlier missing-notice review, not the remaining
native and redistribution checks. The Radar YARA data and asset notice
matched the two upstream files at d3043062b1385ec7bc8ea78a8de8a4d23416a931.
The [notice index](../THIRD_PARTY_NOTICES.md) records independent upstream
references for the packageurl-python text, companion manifests and YARA
engine. The pinned app archives now include these notices. Comparison
against the previous wheel found changes only in notices, package metadata
and RECORD. No runtime code changed.

Private output: evidence/review13. Repeat the commands above with
a fresh output directory.
All three XML inventories validated, all 145 manifest entries matched,
and the component and graph counts were unchanged. Unsigned SHA-256:

* Wheel: `be2ea04521a8cdf99e90cec12a7c6102b2a6419f7282add758384f59ad5f79e9`
* Source: `2c7949d18a3d767941388f76bd89e759cc69e8e6bd5e17d0d99571128b9721f1`
* This run's SHA256SUMS: `e3e3fbb790982c67a69fd45d8e51d733540ee619f8a9abc97c9a36825a87714c`

### Installer prerequisite changes · 7c33717

Re-ran release_evidence.py against build13 using evidence/review14.
All three XML inventories validated and 145/145 SHA256SUMS entries
verified locally. The app archives were unchanged. Unsigned SHA-256:

* scripts/setup.py: `31906eca25a90d1083637ebded742b5b8475a30a64497b784f9cba277116e69e`
* SHA256SUMS: `b62fc1a5f0abf53e7c7f8ae3561ba42c6c813ecfc9778259620dc63bf1932695`

This refresh does not resolve outstanding rights or native linkage questions.

### Private dev2 candidate · 6b78c14

Build and review locally using the same interpreter, approved build lock
and runtime environments described above. For this revision replace
build13 with build15 and review13 with review15 in the commands. Use
`python3.12 -IB -m build --no-isolation --outdir evidence/build15`
in the hash-locked build environment before running the allowlist tests.
The previous hashes are historical evidence and will not satisfy dev2 pins.

The archive allowlists and exact source/resource checks passed. Compared
with the reviewed dev1 wheel, the only changed members after normalizing
the versioned metadata directory were audit.py, host.py, METADATA and
RECORD. All four release controls passed. All three XML inventories
validated and all 145 manifest entries verified locally. Runtime inventory
counts remained 92 components per host; the build inventory had 8.
These are private, unsigned SHA-256 values:

* Wheel: `363e85579917c0fd0ae5215c18a241db078ecac551464c33044ea68a116b8068`
* Source: `1cb390ddcb46d5249dc4677df5475a5ab5acbeac4bbb9cb843dc9b67d0d94405`
* SHA256SUMS: `701ba2f4779279e6d7b7ddf0fec16a29983988f3157c7ff7699c6d48ee801ceb`

No new upstream scanner release or redistribution approval is implied.

### Private offline archive review · b187954

The same release generator now accepts --offline-bundles. Run locally
with the reviewed build15 archives, locked Python environment and approved
wheel directories. The destination must be new. This is a private test
build, not permission to redistribute any component.

    python3.12 -IB scripts/release_evidence.py --offline-bundles \
        evidence/build15 evidence/review16 evidence/runtime-wheels \
        evidence/build-wheels evidence/linux-aarch64
    (cd evidence/review16 && shasum -a 256 -c SHA256SUMS)

All three XML inventories validated and 147/147 entries in the outer
manifest verified. These **unsigned** SHA-256 values identify the exact
local test artifacts. New inventories can have different IDs or timestamps;
do not assume identical archive bytes across builds.

| File | SHA-256 |
|---|---|
| SHA256SUMS | `1cabff3179bd5199ce4dcd60b495d53bcfc52a1223632ea3a6174c7ad13eca9b` |
| install.sh (checkout) | `6086c4f4bbc227c169ebcf678af337f4455889ac98e92db06d451c12363df134` |
| scripts/setup.py | `f271baf24e0e5764aa9171444ca932d0078f854510cbfc71d50b86185ebe3363` |
| mavris-1.1.0.dev2-macos-arm64-experimental.tar.gz | `f7bfde50eef5c457f2d2ab1ff8adcbe5f9ac8a4042f3a3e551c47054ddad5b2c` |
| mavris-1.1.0.dev2-linux-arm64-experimental.tar.gz | `ee91011557c3e54b8d52c2ce2b8e6e39553bc252e978314bf14541dd5fa48c96` |

The archive launcher selects offline_setup.py, a byte copy of the
checkout installer. Each inner manifest covers the launcher, installer,
90 wheels (including MAVRIS), target lock and sources, CycloneDX JSON,
inventory, target marker, release notes and notices. Notice files are
addressed by SHA-256 with their original member names in inventory.json.
Every identified notice matched its inventory hash. **This does not
establish completeness of upstream notices or redistribution rights.**
No Python runtime is redistributed. No signing identity was created.

### Managed removal refresh · 95bf0a1

Use the preceding private build command with a fresh review17 destination.
This installer changes the available removal options without changing the
application wheel or dependency locks. The review16 digests are historical;
use these **unsigned** values only for the corresponding review17 files:

| File | SHA-256 |
|---|---|
| SHA256SUMS | `db19b738fda977b754e7d0262dbe731d006ca7cfa6dfbf8a54fd2b6b2d06205b` |
| scripts/setup.py | `951545dfe0e19ea2bcdfbafe000c339653f5e67cd34e0be248291c850d1abc59` |
| mavris-1.1.0.dev2-macos-arm64-experimental.tar.gz | `b9d07d1f5e165061e951123066e57c00f31a9ec491e41633b884c2e6cd8bd201` |
| mavris-1.1.0.dev2-linux-arm64-experimental.tar.gz | `9670175002ee72fcc7f19e587e56a1f35002ee81a94efe4d4d46cf17f696556b` |

Verified 147/147 outer entries, 212/212 entries per archive and all three
XML inventories. The same attribution and redistribution limitations apply.

### Host adapter build · e2c7b57

For the private dev3 run use build18 and review18 with --offline-bundles.
Compared with the preceding wheel, only audit, discovery, host, incidents,
indicators, triage, METADATA and RECORD changed after directory version
normalization. Three XML inventories, 147 outer checksums and 212 checksums
per archive verified. Unsigned, private, not cleared for redistribution:

* Wheel: `10e41cd2524eb396d211b4751d470ca44713071cfb86f22a0deeebe15b56aeb6`
* Source: `0651a68fc273372f0383b8e7f53109bba9f2f348e4d77d30ae930fcbd6802d60`
* SHA256SUMS: `aaeebf7cedf1033aec6255efe3bfd008a13aa3682db9a708ce27d8098f603d38`
* mavris-1.1.0.dev3-macos-arm64-experimental.tar.gz: `d9508efe91bf4ce1dd387ff4c748c3fb9fee7f29486299c7792cc54d7fbfd505`
* mavris-1.1.0.dev3-linux-arm64-experimental.tar.gz: `e07362d907b64691f3e51e3292068e8925e74e78542aa666588e80011f7f6a42`

### Discovery build · 77f99f2

Private dev4 build19 and review19, with --offline-bundles. Source and wheel
allowlists passed. After version normalization only audit, discovery, METADATA
and RECORD changed in the wheel relative to dev3. No candidate indicators or
experimental rules entered the artifacts. Three CycloneDX XML files validated,
147/147 outer entries and 212/212 entries per archive matched. No change to
upstream attribution or unresolved redistribution issues. Unsigned, not public.

| File | SHA-256 |
|---|---|
| mavris-1.1.0.dev4-py3-none-any.whl | `4d377ba68c6a62c01db28e694a61711a7dfd63c4a4308b35852e5ceff27b5eb9` |
| mavris-1.1.0.dev4.tar.gz | `54e6241ddfb3b69f8aea89d3c68e8dc1c6c83344a22a9a1fbc6489ccb89caa93` |
| SHA256SUMS | `853c006c3f5a9a222a397fc4fcdac7c1adeb6804946a6863ca367432e9d3cc25` |
| scripts/setup.py | `b96b0ddf60ddbdea71a71f43a593b76328ccaad4e0f18cedfecf6300eb858a06` |
| mavris-1.1.0.dev4-macos-arm64-experimental.tar.gz | `3265f6e5df84b12ad79bbdffbfa72342f14f5752b4c2e60e4a34983e47284594` |
| mavris-1.1.0.dev4-linux-arm64-experimental.tar.gz | `8bad147ffb6c33f8b723a92254b9ff400c1b9ef049cb5437031bae8646b873e6` |

### Candidate dependency review · f8da5b2

This is an offline review of the existing x86-64 wheel selections, not
a Windows or Linux x86-64 release. No candidate wheel was imported or
installed. Run from the trusted checkout with the same dev4 inputs and
release tools used above, plus the two target wheel directories:

    python3.12 -IB scripts/release_evidence.py --review-x86 evidence/build19 \
        evidence/intel-target19b evidence/runtime-wheels evidence/build-wheels \
        evidence/linux-aarch64 evidence/linux-x86_64 evidence/windows-amd64
    (cd evidence/intel-target19b && shasum -a 256 -c SHA256SUMS)
    python3.12 -IB scripts/crypto_markers.py --review-x86 evidence/runtime-wheels \
        evidence/build-wheels evidence/linux-aarch64 evidence/linux-x86_64 \
        evidence/windows-amd64

The manifest in this private run was
`0fe8ac94a6bb1463afd2e34cdad0a541eb7352321405f1349c8bec78ab352dd7`.
195/195 entries matched. All six CycloneDX XML files validated against
the bundled schema. JSON and XML identities, digests and dependency edges
were checked against the inventories. The three candidate directories
contain dependency evidence only, not a MAVRIS installation claim.

| Candidate | Wheels | Edges | Native members | Unresolved expressions | No notice found in wheel |
|---|---:|---:|---:|---:|---:|
| Linux x86-64 runtime | 89 | 153 | 162 | 7 | 2 |
| Windows x86-64 runtime | 90 | 154 | 285 | 8 | 2 |
| Windows x86-64 build | 9 | 8 | 0 | 3 | 0 |

Counts are per profile, not unique licenses. A missing expression is a
metadata review flag, not proof of missing rights. Both runtime sets lack
identified in-wheel notices for modelaudit-picklescan and packageurl-python.
The external notices recorded above do not resolve native linkage. The
Windows build includes Colorama 0.4.6; the original license file was retained
under its content hash. No original-code license decision follows from this.

The Windows native count includes 21 NumPy .lib archives missed by the
previous suffix list. All 21 had archive magic. Counts identify files, not
individual linked libraries. The x86-64 cryptography binaries contained
OpenSSL 4.1.1 strings and the Linux x86-64 YARA wheel contained a 1.1.1w
string. Observed member hashes matched the inventory. No matching string
in the Windows YARA wheel does not establish absence of embedded crypto.
The [native review restrictions](#bundled-native-libraries) still apply.

Rechecked all six locks against the retained OSV snapshot above. The
Windows build adds no new package/version pair relative to the runtime
sets. Of 97 distinct pairs, 27 had relevant active records; no matched
or unresolved version comparison. This does not clear native components.
Seven release tests and five advisory tests passed.

The ordinary ARM64 bundle path was rerun separately: 147/147 outer
checksums verified. Compared with review19, only SBOM.cdx.json changed
in each 212-entry inner manifest. Only the serial number and timestamp
differed in those SBOMs. Rebuilds are not byte-identical. The original
review19 archive hashes remain the references for the installer tests.

### Worker identity build · dbfa7f3

Private 1.1.0.dev5 build20 and review20. The package allowlists and
resource byte checks passed. Relative to dev4 the wheel changed only
audit, isolation, linux_guard, worker, METADATA and RECORD after normalizing
the versioned directory name. Three XML SBOMs validated, all 147 outer
entries and both sets of 212 archive entries verified. Scanner and asset
pins are unchanged. Unsigned, no redistribution clearance.

| File | SHA-256 |
|---|---|
| mavris-1.1.0.dev5-py3-none-any.whl | `11615054f2cb76636b164d0c529b484a59cc55690810050bd43ffdd2a3b4463d` |
| mavris-1.1.0.dev5.tar.gz | `3af43a778d764f8b52d49a255f7a1fbcc258a7e68f4ac6017a871edf44c3a646` |
| SHA256SUMS | `523dd0d9c34424d7d559ac798f48ba6703ef67951ca584fb2160f7d0d31b6fe3` |
| scripts/setup.py | `4bb349a72d2965a3c825a53ae21d924765273975603f7db967fd670c3a6b2bba` |
| mavris-1.1.0.dev5-macos-arm64-experimental.tar.gz | `1cec67d47888fcbec1addc3b89feb5f989507367b6290944ba8b084fe41465ea` |
| mavris-1.1.0.dev5-linux-arm64-experimental.tar.gz | `dc91dbb7b8205fb3c0f39795f6386aa0a964a573c0ad173a94e73612c1699576` |

### Scope build · 39d614e

Private dev6, build21 and review21. Unsigned. No change to dependency
or rule pins. All 149 outer checksums and both 214-entry inner manifests
verified. Both installers include README.md and SECURITY.md. CycloneDX
inventories cover each ARM64 wheel set and the build environment. The
existing native and rights review remains open. These checksums identify
this build only; obtain them through a trusted channel independent of the archive.

| File | SHA-256 |
|---|---|
| mavris-1.1.0.dev6-py3-none-any.whl | `28233cf864034c538c17480d7173861908e059fb03e8666d629c5620628def6d` |
| mavris-1.1.0.dev6.tar.gz | `650594c9c729f1ad1fcf29186e30a2956d01869d13f2f75ccd2a1adae8913a1d` |
| SHA256SUMS | `f5f3e3e1ca5160b11366c3d98bb6797047e80a05bcd84262053d969ae86436b8` |
| scripts/setup.py | `e9c2a61c5a62d14491f4b30de6e08e4b1022f4b6b9b7aabdcd5058a130225ffb` |
| mavris-1.1.0.dev6-linux-arm64-experimental.tar.gz | `599efa3425535740a138d785a9a5d3678e4437992f5650ed16e2d953cc67126b` |
| mavris-1.1.0.dev6-macos-arm64-experimental.tar.gz | `1afd7626e75d5c7faeef9acbd77c7e2e23c54281fe63ac4695b01914392d316b` |

### Native import evidence · dev6

Private local review, not part of the application, installer or shipping
dependency set. Use the existing locked review environment and an independently
trusted installation of matching LLVM tools. The path below is an example.

    python3.12 -IB scripts/native_links.py \
        --llvm-readobj /opt/homebrew/opt/llvm/bin/llvm-readobj \
        evidence/runtime-wheels evidence/linux-aarch64 \
        evidence/linux-x86_64 evidence/windows-amd64

This verifies the four lock/source pairs and wheel bytes, then pipes selected
members to offline LLVM tools. It does not import wheel modules, run binaries,
extract files or ask the host loader to resolve libraries. The JSON includes
tool, wheel and member hashes. Exit 30 identifies unresolved dynamic members.
Archive containers are recorded separately even on exit 0. No exit code
grants redistribution approval.

| CPython 3.12 target | Dynamic members read | Direct import entries | Archive members not analyzed |
|---|---:|---:|---:|
| macOS ARM64 | 157 | 237 | 2 |
| Linux ARM64 | 158 | 382 | 2 |
| Linux x86-64 | 160 | 421 | 2 |
| Windows x86-64 | 158 | 1,437 | 127 |

All 766 member identities matched their release inventories (review21
ARM64 and candidate review19b x86-64). The first reader left seven
universal Mac binaries unresolved and reported library install names as
imports. The corrected pass selects the ARM64 slice, checks the Mach-O
command count and excludes LC_ID_DYLIB. All 633 dynamic entries parsed.
No Intel Mac slice was assessed. The 133 other files had archive magic;
their constituent objects remain unassessed. Nine release tests passed,
including wrong-architecture, incomplete table and self-name controls.

**What changed:** both Linux YARA extensions name the corresponding
bundled libcrypto in their ELF dependency tables. The macOS YARA extension
names its bundled copy via @loader_path. Repeating the marker scan and
joining on wheel and member SHA-256 confirmed the [versions above](#bundled-native-libraries)
for those exact library files. Windows YARA imports CRYPT32.dll and had
no direct libcrypto import. All four cryptography extensions contain the
4.1.1 marker without a direct libcrypto import. That is not evidence that
they lack statically linked cryptographic code.

The review also identified CRC32C, OpenBLAS and compiler runtime libraries.
Three Windows wheels (NumPy, ONNX and ml-dtypes) carry identical bytes of
the renamed msvcp140 DLL. Count each redistribution separately. File names
and direct imports do not establish supplier rights, compiler options,
security patches, actual runtime resolution, delayed loads or reachable
behavior. Native provenance, applicable notices and advisory assessment
remain open. Neither the installed baseline nor scanner pins changed.

Local run: Homebrew LLVM 23.1.7. JSON SHA-256
`664c0339701b420ee9887935cf0b44a70173db421f466ee7afc742b556aa912c`.

### Archive header follow-up · dev6

Run the native import command above with llvm-ar alongside llvm-readobj
and llvm-objdump (same trusted LLVM release, Unix review host with
/dev/stdin). This supersedes ARCHIVE_UNINSPECTED for the 133 containers
in that run. It does **not** establish licensing or vulnerability clearance.

The review compared the ordered llvm-ar member list against the LLVM
object headers, preserving duplicate names. It refused thin archives
before dispatch. The Windows comparison initially left four NumPy import
libraries unresolved because they also exported ordinary functions. The
revised check requires matching names and symbols in the companion .pyd
export table, not a Python initializer prefix. All 209 short import records
matched 19 adjacent extensions. A missing, extra or renamed export fails
that comparison. No archive member was extracted or run.

| Target | Archives | Ordinary headers | Short import records |
|---|---:|---:|---:|
| macOS ARM64 | 2 | 9 | 0 |
| Linux ARM64 | 2 | 9 | 0 |
| Linux x86-64 | 2 | 9 | 0 |
| Windows x86-64 | 127 | 384 | 209 |

All 620 member records reconciled. The 766 parent identities and all 633
dynamic import results matched the preceding run. Release tests: 11/11
passed, including changed order, missing objects, wrong architecture and
COFF symbol/target mismatches. JSON SHA-256:
`92dd7fc9fb3f76d98cfc62c82c6da0abfde1914c0ba3f2bbee8441ba50349576`.

Ordinary object headers do not reveal all statically linked components.
The COFF comparison covers short import records, not the contents of
ordinary objects or runtime behavior. Supplier provenance, redistribution
rights, patch state and target execution still require separate evidence.

### Offline installer refresh · c3da17b

This private review22 record supersedes the [initial dev6 archive
checksums](#scope-build--39d614e) for setup. The archive filenames are
unchanged. Use the exact hashes below, obtained independently of the files.
The application wheel and sdist remain the 39d614e build. Unsigned;
no redistribution clearance.

| File | SHA-256 |
|---|---|
| SHA256SUMS | `e5dd57216a3628bd827a1fd80417055f21f15a168b0bf864ff3761d317aad5f0` |
| scripts/setup.py (checkout) | `79ec167c75d1708c99da454209ea4441e8c6b1f63414a80c8f31ad4f42c5cbd1` |
| mavris-1.1.0.dev6-macos-arm64-experimental.tar.gz | `8df68156839ac5a12b7ce1dc30b92e7268c4ee5cce4fc4118c70383acf2b4973` |
| mavris-1.1.0.dev6-linux-arm64-experimental.tar.gz | `4b0c507039034d370c78f65335186306bcbc2bffbe36e714f317b2c7d86b3338` |

Verified 149/149 outer entries, 214/214 inner entries per target, and
three CycloneDX XML files. Only the installer, SBOM JSON and inner manifest
changed within each archive. The archived installer differs from the
reviewed checkout script only in its build flag. See the [rehearsal
results](experimental-setup.md#offline-mode-binding--c3da17b).

### Mount policy build · 2b55a71

Private dev7, build23 and review23. No change to dependency, notice or
indicator pins. Exact package allowlists and source bytes verified. Only
audit.py, discovery.py, host.py and packaging metadata changed in the
wheel. Three CycloneDX XML files validated. All 149 outer hashes and each
archive's 214 inner entries matched. Unsigned; do not redistribute. Obtain
the reference hashes independently of the files.

| File | SHA-256 |
|---|---|
| mavris-1.1.0.dev7-py3-none-any.whl | `7b76f55e082368c25f40908ba70d278322f657ffa702f51f12bb16b4b2133d57` |
| mavris-1.1.0.dev7.tar.gz | `589eb73707547537f3defe2ec19577a1da2d7051ef6e39ee8af13f1a164518c1` |
| SHA256SUMS | `e2cb7a38fd179daf824e77afc86419bb95933b18171e86176bd780aeb9472e40` |
| scripts/setup.py | `1e834699a782e79da94d66bafb4e25c8288ad27dd011869e1f717c6e6f4e69f2` |
| mavris-1.1.0.dev7-linux-arm64-experimental.tar.gz | `d4ff6abc7d9e4baef5e586cd02718c19d3f084e172e21817b8f8cd94102c4f10` |
| mavris-1.1.0.dev7-macos-arm64-experimental.tar.gz | `2972a0d4302d880965a21954c8ec6ab10f211c073668a52b7a5c6061269b5e0a` |

### Provisioning rehearsal · 1389c06

Private unsigned review31 supersedes review23 for installer testing.
Same build23 application wheel and sdist; no new dependencies or permissions
to redistribute. Repeated the [offline generator](#private-offline-archive-review--b187954)
with build23 and review31. All 149 outer hashes, 214 inner entries per
target and three CycloneDX XML validations passed. Compared with review23,
only scripts/offline_setup.py, SBOM.cdx.json and SHA256SUMS changed inside
each bundle. The archive installer matches the checkout with only the
offline flag changed. [Setup results](experimental-setup.md#mac-build-step-network-restriction).

| File | SHA-256 |
|---|---|
| SHA256SUMS | `4e83936d0769960b6c829b7492f93f656c24894213086dddf534ac48fdfb04b8` |
| scripts/setup.py | `689940887a3995d303ef227e1c7a3e2e93810c04c1a216836a15238da49d3c14` |
| mavris-1.1.0.dev7-linux-arm64-experimental.tar.gz | `ab3be2883617b78e83c85649a099ab1a30a89aac071b83cb971f4cb947d62b16` |
| mavris-1.1.0.dev7-macos-arm64-experimental.tar.gz | `6732db2d2292fd1da04c2fe497ae4c80f554e09cbcbafb8154fed791d6921a70` |

### Notice evidence by exact wheel member

Private review32, source bb75462. The [review index](../scripts/notice_review.json)
identifies ten packages for which the previous generator could not establish
a declared SPDX expression. These are **notice text observations**, not
licensing conclusions about entire binaries. They do not change the
publisher declaration field, remove unresolved review flags or authorize
redistribution. The generator verifies the locked wheel first, then requires
the specific package version, notice path and one reviewed notice digest.
A changed version, renamed file or different bytes stop generation for a
listed package. Review a new notice before adding its hash. An unlisted
component receives no such evidence. Check its inventory separately.

| Selected notice | Text identified | Boundary |
|---|---|---|
| GGUF | [MIT](https://spdx.org/licenses/MIT.html) | GGUF Python project, not all of GGML |
| pyasn1-modules | [BSD-2-Clause](https://spdx.org/licenses/BSD-2-Clause.html) | Two numbered or bulleted redistribution conditions |
| Jinja2, s3fs, Colorama, SciPy | [BSD-3-Clause](https://spdx.org/licenses/BSD-3-Clause.html) | Includes the non-endorsement clause; SciPy's opening notice only |
| Safetensors, trove-classifiers | [Apache-2.0](https://spdx.org/licenses/Apache-2.0.html) | Standard license texts, not a review of linked code |
| pathspec | [MPL-2.0](https://spdx.org/licenses/MPL-2.0.html) | Build dependency |
| python-dateutil | Apache-2.0 and BSD-3-Clause text | Apache scope names contributions after 2017-12-01 and relicensed contributions. Retain both notices. Do not infer a choice for the whole package. |

The full original files remain in the private notice bundle. No attribution
was guessed when the reviewed text did not establish the project holder.
Windows Safetensors has a separate byte digest, matching after line-ending
normalization. The generator checks original bytes, not normalized text.
SciPy has three distinct notice digests. Its conditional sections mention
OpenBLAS, LAPACK, GCC runtime and libquadmath. The project notice is not
evidence of which of those components a particular binary links.

Reproduce with the reviewed CPython 3.12 environment:

    python3.12 -IB tests/test_release.py
    python3.12 -IB scripts/release_evidence.py --review-x86 --offline-bundles \
        evidence/build23 evidence/review32 evidence/runtime-wheels evidence/build-wheels \
        evidence/linux-aarch64 evidence/linux-x86_64 evidence/windows-amd64
    (cd evidence/review32 && shasum -a 256 -c SHA256SUMS)

Use a fresh destination. The release suite passed 15/15. All six CycloneDX
XML files validated. The generator checked the notice properties against
both JSON and XML. The six inventories contained 34 scoped records:
7 each for macOS ARM64, Linux ARM64 and candidate Linux x86-64, 8 for
candidate Windows x86-64, 2 for the Unix build and 3 for the Windows
build. All other inventory fields matched review31 or the corresponding
intel-target19b candidate. No x86 installer was generated.

All 199 outer checksums matched. Compared with review31, only inventory.json,
SBOM.cdx.json and SHA256SUMS changed in the two unsigned private archives.
These hashes supersede review31 for the notice rehearsal only.

| File | SHA-256 |
|---|---|
| SHA256SUMS | `fe3635ab36484eb8190e94d0b132523f9f4f55e0680bd0ae86cddac78cefd582` |
| mavris-1.1.0.dev7-linux-arm64-experimental.tar.gz | `e6dd69c70d81a280440ed782a76afcd29db25766d11139ad6157da8f2eea1f66` |
| mavris-1.1.0.dev7-macos-arm64-experimental.tar.gz | `7d033044bf5ecf23fd4f3d38c836358c2e909d3f917339e234711308a183ae0a` |

Both ARM64 rehearsals passed the 214-entry checks, isolated setup, doctor,
inert scans, incremental reuse and default removal. The Linux observer
reported no covered egress calls between working controls. The Mac
observation limits in the [provisioning test](experimental-setup.md#mac-build-step-network-restriction)
still apply. No release authorization or native dependency clearance follows.

## Offline review build · 605fd1f

Unsigned private dev8 engineering artifacts only. The new review modules
use cryptography 51.0.1 and packaging 26.4 from the existing runtime locks.
No third-party rule was added. Existing license and native provenance
blockers remain. The six CycloneDX XML files validated, including the
x86-64 metadata candidates (not runtime tests). All 199 checksum entries
verified. Exact SHA-256 values for this build:

    source    5a54a3742920f71192883788a3e03c4e59b71d0604e5954e282cfff6d1806468
    wheel     e9d084f0a389ace5e4e51250de6c0b35c09ca4be4afab1ce3f2c000fcc31fad4
    macOS ARM64 archive   bfde2ba9095ff94f4895104d1ae71454ba77bbec18895acbc3850c34bde76365
    Linux ARM64 archive   c0a0e05107da44f4c6a987eb2e4cb38de4b9a5bbfa21146593d214f0e1d2d689
    SHA256SUMS            6cf0fe4c72c9c8cbed98da36a7b75de15d73adc6c21515c0a5a39f95cfd2b68d

Both offline rehearsals verified 214 entries per archive, rejected missing,
modified and external wheels, passed doctor, CLI scope and inert scan
checks, and removed the disposable installation. The local Debian ARM64
monitor observed the control events and no covered outbound attempts.
Equivalent whole-process observation on macOS remains unresolved.

## Signed assessment build · b205db4

Unsigned private dev9 build. Both ARM64 installers passed the offline
archive exercise, including 214 checksums each, missing, altered and
external wheel controls, doctor, inert scans and removal. The Debian
container observed the positive controls and no covered network attempts.
Mac process-tree egress observation remains incomplete. Six CycloneDX XML
documents validated and all 199 manifest entries verified. No new dependency
or third-party rule. Redistribution is still blocked.

    source    f36cf37a9c2579c4e9ea7859963365d6333244ebe356894ee6f61a4782d15f93
    wheel     d767c1c8bbf232a1378ebd40202e92c2929cafb27d526b04d50847aaa7d90626
    macOS ARM64 archive   b560982c9bd59061fecbfafe05848283eb255f3c4e738caa31d5e6a388a61020
    Linux ARM64 archive   7f9a67b8829d22dd835114ddb1914188f91809db6e8b81803c99ca24b84f971f
    SHA256SUMS            e0410eb46dc6878f81bcdf3b377bfb38566b22979d44bbaf569e5d56b1f03c72

## Selective refresh build · 50b1268

Private, unsigned dev10 artifacts. Not cleared for redistribution.
All 199 manifest entries verified and six CycloneDX XML files validated.
Both ARM64 offline rehearsals verified 214 archive entries each, refused
missing, modified and external wheels and passed doctor, CLI scope and
inert audit controls. The Linux observer saw both controls and no covered
network attempts. Mac process-tree observation remains incomplete. No
dependency pin, upstream license or redistribution approval changed.

    source    609e637ba4322a9b8eac430fe03b433d8f74870c47f76798b6ce5739d079d863
    wheel     e5d81950ff0458c95c746cf8e7e5694db9c7ca97829c908145bdf88b6fc5517a
    macOS ARM64 archive   b0505d334bb39caac7e1b821f8233e241d387d447945cde6bc85f86ec146e93f
    Linux ARM64 archive   7b140b30bce029404276d37d027c66b18de975cd2b6f1984beeb6493aaed2067
    SHA256SUMS            08aed6d381bf1084cbd5b99ebb966b9ef4df8d1a367cb1fe00be64b703dc2ca9

## Package assessment build · eec2cd7

Unsigned private dev12. All 199 manifest entries verified; six CycloneDX
XML validations passed. Both ARM64 archive checks covered 214 entries
and 90 wheels each. No redistribution clearance or new third-party grant.

    source    7c48b43290ab7fde527d9716359ffb1c08121ef958c5f1a0f252254164b21955
    wheel     7f795fdae7a08bbf50c8cfddc1c3e1f9b4eb473db716458d61c27eb9d47c2f14
    macOS ARM64 archive   654e407d63bf204637422d6cb4e3d12a0ba8f18c4f68dd8aafda4f509f23a198
    Linux ARM64 archive   03da347ded8368551c4c5364a449ebee5a12e95d29b6fe584103d0779a92dddb
    SHA256SUMS            25b431872cc30625d965ded4d0b20723cd400c012fd7e8683e0d91ceff7aa6cc

## dev12 installer correction

These private experimental installer rebuilds supersede the dev12
archives above. Verify by hash, not filename. Application wheel and
source distribution remain at eec2cd7. The installer changed, not the
application or dependency pins. All 199 manifest entries checked and six
CycloneDX XML files validated. No release authorization or signature.

    scripts/setup.py      4d84d5a74e3d5c590a6d1e2dee3420582bad17bdbdd656190bdd3d92306feda6
    macOS ARM64 archive   e82b509648724fed537133139151ecb46d90d3d25f0fec50a4d4b437a89991e4
    Linux ARM64 archive   a6ed7fc9110cabcb008c049cea40f9dd0c13ddc0c64957f81b048629c5fa5cbc
    SHA256SUMS            794dd77273750ca0b5fcdf795291241225086e06507a5cb6c215890115a1f90d

## Native OpenSSL notice bindings

At 65b7964 the private release generator binds a source notice to a
specific YARA wheel digest, library path, member SHA-256 and exact version
marker. It rejects a new wheel or changed library until reviewed. The
binding lives on the **nested file** in both CycloneDX serializations,
not in the license declaration of the parent Python project. The
corresponding inventory entry is `yara-python.native_notices`. The
archive carries the unchanged source notice as `LICENSES/<notice_sha256>.txt`.
Only the target's applicable supplemental notice is added. Neither the
MAVRIS wheel nor the scanned third-party wheels were changed.

| Observed marker | Where observed | Reference source and unchanged local copy |
|---|---|---|
| 1.1.1w | Linux ARM64 and candidate x86-64 libcrypto members | [Upstream](https://github.com/openssl/openssl/blob/e04bd3433fd84e1861bf258ea37928d9845e6a86/LICENSE) · [OpenSSL and original SSLeay terms](../LICENSES/OpenSSL-1.1.1w.txt) |
| 3.5.0 | macOS ARM64 libcrypto member | [Upstream](https://github.com/openssl/openssl/blob/636dfadc70ce26f2473870570bfd9ec352806b1d/LICENSE.txt) · [Apache-2.0 text](../LICENSES/OpenSSL-3.5.0.txt) |

The Git blobs matched both upstream revisions. Retain the complete notices,
including the legacy attributions and acknowledgment conditions. See the
[project's licensing policy](https://openssl-library.org/source/license/).
No separate libcrypto member was found in the candidate Windows YARA wheel.
This is not evidence about static linkage. These mappings do not cover the
separate cryptography extension. A version string does not prove a source
revision, build options, patches, reachability or redistribution rights.
C13 and C14 remain open. No signing or distribution approval.

The 16 release tests passed, including altered marker, member, wheel and
notice controls. Six XML documents validated and all 201 release manifest
entries matched. Both ARM64 offline rehearsals checked 215 entries and
90 dependency wheels each, verified the nested notice against archive
bytes and exercised setup, both doctors, inert audits and default removal.
The Debian ARM64 observer reported no covered outbound attempts and saw
its controls. Mac whole-tree observation remains incomplete.

These private dev12 archive hashes supersede the installer correction
hashes for this rehearsal. Application, installer and dependency pins are
unchanged. Select by digest, not by filename.

    macOS ARM64 archive   9e7a2201b31c3a518373adba66dbd1f7729c9c43328906625341b70abef5c74a
    Linux ARM64 archive   624d8663f7b52cf93d74de41d03da7cc42a059a31fab54d87e1d1eaca887aaa6
    SHA256SUMS            dac2b323a8468fe72e3bef4c97ad59c4990b731b3dd96557fc3d8fc29dd88ca0

## Supervised dev12 installers

Installer eb1c2fb, application eec2cd7. The [process-group change](experimental-setup.md#setup-process-groups)
supersedes the previous installer archives only. Wheel and dependency
pins are unchanged. This unsigned private rehearsal checked 201 release
manifest entries and six XML documents. The offline checks on both ARM64
targets covered 215 archive entries, 90 dependency wheels, native notice
binding, damaged wheel refusal, both doctors, inert model exercises and
default removal. Local Debian ARM64 passed the egress observer controls
without a covered notification during setup. Mac whole-tree observation
and redistribution approval remain open.

    scripts/setup.py      735734a4d89faf8961fe33c4df4858655dd4614f8348c069ad968715a08c7834
    macOS ARM64 archive   f1ea5b04a04aa80406a73ed31da5f434ba4061bfbc123eef5cbb0ded1a5c88f7
    Linux ARM64 archive   6b594d6fd1cde7853ee77797e85572df6ba935ba760445a1945c68d2267d43e4
    SHA256SUMS            1db65237216457364ea8bdbc28c6be396a80ca33e747c0036a743a4035c6cb8a

## dev13 discovery build

Private, unsigned application and installer 124026d. Source and wheel contents
passed the allowlist check. Six CycloneDX XML files validated and 201 release
manifest entries matched. These are local integrity measurements, not
publisher signatures or redistribution permission.

    wheel                 8b5e4b840c80f184dfc8fcd385125ceadaf75da719063d40b7cbcc32f2302784
    sdist                 baf26980870174aee7bb09690af6abaa69165f309ad64c798732cec38a28fadc
    scripts/setup.py      9b549d67a6e4fcb0a0d74fb82f79674e6e1299a5820db22024000e60a4d82dae
    macOS ARM64 archive   cb0c165567058a365f31ece5bdac432481e0e0590b6b0c6e4e70451fc328c63c
    Linux ARM64 archive   820e6248a1852bf9181b41e97a310ef90f961d65fd2cd8af2ec474178067f75d
    SHA256SUMS            a7c19df6a7a4e3ec9403b99c6b51320a13af9a7e60cd622f391c6c24c4c0ccb0

## dev14 path filter build

Private unsigned build d38e931. Wheel and sdist allowlists matched.
All six CycloneDX XML files validated and 201 release manifest entries
matched. No Windows installer was built. These local digests are not
signatures or permission to redistribute.

    wheel                 a7c246a28b809ca065a280ac0b8821b85897f55a5f9ae066eb32dd8602784197
    sdist                 d0bd4992a93c0f89df30446113729b670e94c28280c50bd2b97469fa07f8ba00
    scripts/setup.py      bb3b923bbd5299e2c8332cefe1126d0997b7bd35ab309cd91d0d8d137d0f580a
    macOS ARM64 archive   7c55f0ae9220cb9c25595f895b7690f59f84737889301dc091db6e72039c9e48
    Linux ARM64 archive   df676909501cfb2b3cccc28cab544f284fa2679b8b2cd3865127791e722a5b6f
    SHA256SUMS            93540c23738bf84d756cd8eec2356061102ce6dddbe1f67350a0146a6f9b55c9

## dev15 component evidence

Unsigned private application and installer d7b36d5. Wheel and sdist contents
matched their allowlists. Six CycloneDX XML files validated and 201 release
manifest entries matched. These are local integrity checks only.

    wheel                 2f19b4cb84786a2b2950571cd7b53b1d7404e694c744c67d05e1e89f92cb0878
    sdist                 9b8eea9d755e9598bd8acc981485d97a5f911eb686f181cf117f325f9d0988d2
    scripts/setup.py      a917ac6d89c13627140870a22d162f046370f654704663ed8aa1a759e6a10fd0
    macOS ARM64 archive   be6d7d6205e756fefe6d957980e9d8d77a61d70d91ac9b87f0f667dfe7df7c61
    Linux ARM64 archive   dc1153dace5ba9f635d4a76e9844856d751e8246ffbd91e2e0130f72939c5af7
    SHA256SUMS            81e4d47a2e7e336620b41a3aa61dd019591e688d1546e3c567d5213a2c2f6881

## dev16 managed installations

Unsigned private application and installer 7864f9d. Source and wheel contents
matched their allowlists. Six CycloneDX XML files validated. All 201 release
manifest hashes matched. These local integrity checks do not authorize
redistribution or establish publisher identity.

    wheel                 3b17f8de928a74682a78386e0347e486546fea50dd9fc2224adf26dfbaa9bac3
    sdist                 90c5c1da1be117ae63ac79ca1b56a7990fb321b696fc72cf8b3431b1ec3ec84a
    scripts/setup.py      6b86ada79849e20ef226d64e88aa1704701afc22ed0913ec52b7b6888a6f1530
    macOS ARM64 archive   ed5d3be866b637abe9d6ce7a72921effdb546e2f39c7dfd64f94a5d5f372616d
    Linux ARM64 archive   ebc90ee7041c7a697f4d05c20858d2eedeb509ddf65e4de816a39305802e0463
    SHA256SUMS            2c9e1aa57d6d224d136122cc94df7ad2e3c91cbecbfe54fd12942aafa6e6d827

## Dev17 original code license

The original code now uses Apache-2.0. The source archive, wheel and
offline bundles carry the [license](../LICENSE). The wheel declares
the SPDX expression and includes NOTICE.md. The package check compares
license bytes with the checkout; the offline test pins the license digest.
This review does not change the terms or redistribution status of dependencies.

Private, unsigned evidence, 21 December 2026. Package allowlists and
19 release tests passed. All 202 entries in the evidence manifest verified.
The following hashes supersede earlier experimental packaging for this build:

    source                2ba47e74c73610bf464058234169e8c14403cad1d4ceebb5b60954cfe4d78568
    wheel                 562d99b4a3800f8320e93cf74d2f9f31d1963dea7a66daa1f5e279089e54cf72
    setup.py              294cdb355bde64b577be227513de6f35dc85835695987ef0f4560cecc3a2e135
    macOS arm64 archive   33f059eab9aa6eff0018625d139b7fc2a85cc3eac790f231ab2d15f45287afc5
    Linux arm64 archive   b0ef4244e74ab3a8416026a7e6facc01b346946b484c61b2e426191281cb3026
    SHA256SUMS            e11a2a2ed43fd0ae41d6a95234512adca109bebf74a2316ece518bc4e3ed6863

Archive generation does not establish installation or platform qualification.

On macOS arm64, tests/offline_cli.py verified the archive digest, license,
216 manifest entries and 90 wheels. Missing, altered and external wheels
were rejected. Disposable installation, both doctor checks, no automatic
audit, inert QUICK, CLI checks and removal passed. This does not independently
trace all network attempts. No Linux dev17 installer test is claimed.

### SciPy runtime notices on Apple Silicon

22 December 2026 · SciPy 1.18.1, CPython 3.12 macOS arm64 wheel pinned
in [requirements.lock](../requirements.lock). The release generator checks
the wheel digest, exact three dylib names and digests, and the digest of
`scipy-1.18.1.dist-info/LICENSE.txt`. A changed input stops generation.
The inventory and CycloneDX component properties distinguish a matching
file pattern from evidence about a similarly named library.

| Bundled file under scipy/.dylibs | Wheel notice | What that establishes |
|---|---|---|
| libgfortran.5.dylib | lines 132–136 | Matches libgfortran*; declared GPL-3.0-or-later WITH GCC-exception-3.1 |
| libgcc_s.1.1.dylib | lines 132–136 | Matches libgcc*; same declaration |
| libquadmath.0.dylib | lines 917–921 | Pattern ends in .so. No matching declaration assigned to the dylib. |

All 109 native member hashes matched the previous LLVM import inventory.
The ODR extension imports libgfortran, which imports both other libraries.
This is direct Mach-O import evidence, not proof of execution or build
provenance. Nor does an OpenBLAS entry in the text establish that the wheel
ships the named shared object. Keep binary redistribution open pending
corresponding source, build and notice review, particularly for libquadmath.

The unsigned dev17 evidence rebuild below supersedes the earlier archive
hashes, not the application wheel, sdist or installer. All 202 manifest
entries verified. The three XML component hashes and notice properties
matched inventory. The release suite passed 21/21, including changed
wheel, library, notice and file set controls. Linux packaging was regenerated,
not requalified.

    SHA256SUMS            329ca22f911e7941043caa85b5a769ba75f86ff57199be7b4300e8ca294dfa1e
    macOS arm64 archive   81375281939c94829ec58de333e24f1dd476907e9cd26cfe9891dc061cb666f5
    Linux arm64 archive   b5c5145f825cdb06faa2d24ac65478ad0e01f24b5093684420e597b9f5910eaa

On macOS ARM64 the new offline archive passed 216 checksum checks, all
90 wheel checks and nested JSON notice comparisons. The rehearsal rejected
missing, altered and external wheels. Installation, both doctor calls, inert
QUICK, inventory, full inspection, reuse and removal passed. This does not
resolve independent observation of all network attempts during installation.

### Dev17 separate source notices

22 December 2026. Rechecked the [three source notices](../THIRD_PARTY_NOTICES.md#source-notice-provenance)
against the immutable upstream revisions. All three downloads matched the
tracked bytes. The release generator now requires the reviewed dependency
version, declared license and exact notice hash in both the checkout and
MAVRIS wheel. It maps each separate notice to its dependency as
`source_notice` in inventory.json and `mavris:notice:external:*` in both
CycloneDX serializations. Look for those properties separately from a
wheel's own notice members and declared license.

- packageurl-python 0.17.6 and modelaudit-picklescan 0.2.0 have no
  standalone notice in their reviewed wheels. MAVRIS supplies their
  respective project and repository notices, not evidence of terms for
  every linked component.
- YARA's engine source notice does not replace the declaration for the
  yara-python 4.5.4 binding or identify the actual native build.

All six profiles passed export validation. Each of the four runtime
inventories includes all three mappings. Every wheel has at least one
identified notice file or a separate source reference. This counts
file evidence, not redistribution clearance. The source and wheel hashes
remain unchanged. The new unsigned archives replace the earlier dev17
archive hashes for private tests. The release suite passed 22/22 and the
manifest verified 202/202 entries.

    SHA256SUMS            9d1e1511e7564af2efae37491be7ffb283e4871a3c4b09c7f42d8384c452f1a8
    macOS arm64 archive   c01e1e37092e2e3bde00da1387c9b79379df1aefe224446e657271776ccd2f45
    Linux arm64 archive   7e575664bee2d51f60ac2b5cc3ba2606ca33993d60128091b19776e1c2819baa

Both ARM64 rehearsals (macOS and a local Debian container) verified 216
archive entries, 90 wheels, all three external notice mappings and 141
installed notice files each. Native member checks passed for 159 Mac and
160 Linux files. Both passed damaged input refusal, installation, doctor,
inert QUICK, inventory, full, reuse and default removal. Linux observed
the positive and denial controls and no covered egress during setup. This
does not extend process-wide network observation to macOS.

### Dev17 advisory comparison against release inventories

22 December 2026 · [OSV PyPI export](https://google.github.io/osv.dev/data/)
generation 1797914019600725, last modified 04:33:39 UTC. Downloaded the
whole public archive without sending a package list. Checked the generation,
38,952,807-byte size and CRC32C. The following SHA-256 pins reproduce this
comparison; they are not publisher signatures. Use the **current checkout**
review script, not the earlier copy inside the evidence directory.

    python3.12 -IB tests/test_advisories.py
    python3.12 -IB scripts/advisories.py SNAPSHOT.zip \
      --sha256 7d32ef290dbc17db11be4a5307b183db7d28bbd8280ae1b4ab6fba31e3cc149b \
      --inventory-root REVIEW_DIRECTORY \
      --manifest-sha256 9d1e1511e7564af2efae37491be7ffb283e4871a3c4b09c7f42d8384c452f1a8

Both optional flags are required together. Without them the result covers
locks alone. With them the script checks the exact profile memberships,
dependency names, versions, wheel filename identities and recorded wheel
hashes, then compares all six lock and inventory hashes with the pinned
manifest. It does not rehash wheel contents or validate the other release
files. Verify those independently. The application and its two rule assets
are outside this dependency check.

Nine controls passed, including duplicate keys, malformed withdrawals,
conflicting pins and substituted inventory or manifest data. All six
profiles matched. The comparison returned 0: 27,408 records, 651 withdrawn,
97 distinct package/version pairs. Of these, 27 had relevant records
(473 affected entries outside the pinned versions); **70 had no active
record**. No matched or ambiguous versions. On the Mac runtime lock,
27 of 89 had records; none of the eight build pins had records. The
per-package results matched a replay of the December 13 snapshot.
Output SHA-256: `16153c0d2538ae6e4c276d767ec6ccf2338531f78d1f7352ae1eda9c317117de`.

The comparison cannot clear native components bundled inside wheels.
The [YARA/OpenSSL review](#bundled-native-libraries) remains open.

### Dev18 packaging

22 December 2026 · private, unsigned preview. The wheel metadata now
contains the user guide with an explicitly versioned dev17 comparison.
The sdist and offline installers include the workflow diagram. The wheel
is for command-line use; viewing the diagram needs the archive or repository.
Earlier dev17 archives have different contents, not interchangeable hashes.

**Current private test build.** Use these SHA-256 values for the revised
uninstaller. The source distribution and application wheel are unchanged.

    source                e9d4133f9383f7ec5f4ea6448fc06f8c2e94ce76a176d8024d752e8bedd0248f
    wheel                 541f36cc9fec81f066e0fcb5a51d49fdd0ff7f3fbe3373ea48375f54c3f76e50
    setup.py              5c305e8602c69d469b0c08719569ecc897c607ed5c5f04317137f6837a9f83b7
    SHA256SUMS            a2d90a074284d24409a911f70ded3a30a2276b11113858dde4828205f383dc18
    macOS arm64 archive   867efdb327fe39431a3c98241b056d7f2005dd22d946a092340f98bc0999b245
    Linux arm64 archive   f444f89fdf64c266e00ac8737d86cb3d498bf189fe7d5ffe00ce28e54b25604c

All 203 manifest entries verified. Setup passed 18/18 controls and
release tooling passed 22/22. Rechecking the six inventories against
the same December snapshot reproduced the results for all 97 pins.

**Superseded dev18 build.** Retained for earlier test evidence only.
The archive names did not change. Do not use these digests for installation.

    source                e9d4133f9383f7ec5f4ea6448fc06f8c2e94ce76a176d8024d752e8bedd0248f
    wheel                 541f36cc9fec81f066e0fcb5a51d49fdd0ff7f3fbe3373ea48375f54c3f76e50
    setup.py              10fc58db9f3ec29e06b3271ae23e06c2631d6de24b9ec1d49b7d1f02c31355b5
    SHA256SUMS            8ebd816fac6b3875ae25ede3d5a74c22bc59658dde130de3cbeb653658212b6e
    macOS arm64 archive   269691ed891e4f71097f0029250777fe580f4ebb42c2e3ef2d3e19ad32cbd0eb
    Linux arm64 archive   b5646dcb652bcfed2d29446f5bae68b83bbb03f941d8e8bf1ea3591ec06f9b11

Source and wheel allowlists passed, including the README metadata byte
comparison. All 203 evidence manifest entries verified. The release suite
passed 22/22 and setup controls passed 16/16. The [December advisory
check](#dev17-advisory-comparison-against-release-inventories) against the
above manifest and six dev18 inventories yielded the same package results.
No native redistribution or vulnerability clearance follows from that check.

### Dev18 Mac publisher verification

22 December 2026 · [PyPI Integrity API](https://docs.pypi.org/api/integrity/)
publication statements for selected Mac lock entries, not model files.
The [qualification check](../tests/publisher_cli.py) verifies the locked
wheel bytes and uses [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify)
for Sigstore verification. It requires the GitHub Actions issuer, an exact
workflow identity, source repository and revision, transparency log evidence,
PyPI publish predicate, and a single subject with the expected wheel name
and SHA-256. It does not choose trust from the returned publisher label.

| Pinned wheel | Verified workflow repository | Source revision |
|---|---|---|
| GGUF Radar 0.2.0 | Root0ne/gguf-radar | d3043062b1385ec7bc8ea78a8de8a4d23416a931 |
| ModelAudit 0.3.0 and modelaudit-picklescan 0.2.0 | promptfoo/modelaudit | aaad67c694abd203dc678f7b84212634da48d345 |
| yara-python 4.5.4 | VirusTotal/yara-python | 74920b6da9a70a162b3bdc41b30e4af02e5c7dff |
| SciPy 1.18.1 | scipy/scipy-release | f2dbbd50e96f2e0b78024ef271dd072a4a0636c6 |
| cryptography 51.0.1 | pyca/cryptography | 7004813b5d1f573103c5357128c6443fbf49e861 |

All six verified before and after the controls. Verification failed on
six mismatched workflow identities and six altered signature copies.
The wheel names and digests agreed with the dev18 Mac inventory. Two other
lookups did not qualify: the exact Safetensors wheel returned HTTP 404;
google-crc32c returned a different publisher type outside this GitHub
workflow policy. Other lock entries were not evaluated by this test.

A publication signature is not a build recipe or redistribution permission.
The [YARA publication workflow](https://github.com/VirusTotal/yara-python/blob/74920b6da9a70a162b3bdc41b30e4af02e5c7dff/.github/workflows/publish-to-pypi.yml#L54-L77)
enables OpenSSL but does not pin the Mac library there. Its Linux settings
cannot establish Mac patch status. The [SciPy release workflow](https://github.com/scipy/scipy-release/blob/f2dbbd50e96f2e0b78024ef271dd072a4a0636c6/.github/workflows/wheels.yml#L141-L173)
selects preinstalled gfortran-13 for the ARM64 Accelerate build. That
does not identify the exact compiler package or clear the libquadmath
notice discrepancy. No upstream workflow was executed.

For reproduction, separately obtain a reviewed GitHub CLI and trusted
root with `gh attestation trusted-root`. Obtain each listed file's public
`/integrity/{project}/{version}/{filename}/provenance` response from
pypi.org as PROJECT.json (canonical package name). Do not send local paths,
digests or model information. Use trusted executable and root digests;
a new root export or tool version requires a fresh review.

    python3.12 -IB tests/publisher_cli.py --gh /absolute/path/to/gh \
      --gh-sha256 GH_DIGEST --root ROOT.jsonl --root-sha256 ROOT_DIGEST \
      --wheels WHEEL_DIRECTORY --provenance RESPONSE_DIRECTORY

This check runs gh under a deny-network Mac profile in a temporary home
without credentials. Collection is separate and online. Only the test
tool uses gh; neither installation nor model inspection depends on it.
Recorded SHA-256 values for this run:

    gh 2.108.0   2e0b28a17598ba30f446f09628326eeb164e79ab71e65fbc58decaad67a7570e
    trust root   b751601b8a079b8cbacff365715fa4f4dd769f90aed105cf517debc3903fcd91
    result       7bd0f87a9b0d87b6b2ea4014398d1afe92edc892e68a2821d5a76b2184dc09b7

### Dev19 packaging

22 December 2026 · unsigned private preview. The source and offline
archives include the MAVRIS logo, banner, workflow diagram and comparison charts. The Python
wheel contains the README text in its metadata. Verify the SHA-256 for
your platform before extraction.

    source                f718ea575fc20c772c47f4d19d93dc7cea899008a455d63015fb138f67d25a5f
    wheel                 eb35513f4b2fd492cd03edecf459a23589576cd0183e620cfb1a704c607e614f
    setup.py              f253c26a517e8a06fcb94909aaa18fc9480d2268b09cdc537355148e283294f8
    SHA256SUMS            e18e50133271be400b8d01b9ed76ca6079398b7df2e97082f8bda60f3cd2615b
    macOS arm64 archive   e1407344ab4686c17a820310db577cd428642878170843e07f4a8607ffbea659
    Linux arm64 archive   f85610f258ef50b2c34c53bf6bee947d7bd832cae338c0f9ea77ea8b73ea9b90

The source and wheel contents matched the approved file lists. All 211
manifest entries verified. The December advisory comparison reproduced
the same package results for 97 pins as dev18. Native component review
remains separate. These checks do not authorize redistribution.

### Mac native wheel publication records

22 December 2026 · [Exact wheel names, SHA-256 values and signer identities](../results/mac-publishers-dev19.json)
for the dev19 macOS ARM64 runtime inventory. All 24 platform-specific
wheels matched the locked bytes. The two other entries are the portable
GGUF Radar and ModelAudit wheels from the earlier review.

| Publication evidence | Mac platform wheels | Native members inside those wheels |
|---|---:|---:|
| Verified GitHub workflow publication | 17 | 151 |
| PyPI file provenance endpoint returned 404 | 6 | 6 |
| Publisher type outside this verification policy | 1 | 2 |

The six 404 responses were for cffi, grpcio, protobuf, pydantic-core,
PyYAML and Safetensors. The google-crc32c record identified a Google
publisher. None of those seven results establishes a bad signature.
They remain unverified. These are dated observations for specific files,
not claims about every version of a project.

For the 13 additional signers, the repository revisions matched the
upstream release tags, except for NumPy, where the release workflow
revision matched the maintenance/2.5.x branch at review time. The
[NumPy workflow](https://github.com/numpy/numpy-release/blob/ef53c697b0dc7898c38b077844ed30ee69dedf5c/.github/workflows/wheels.yml)
references a source branch. A pinned workflow revision does not identify
the exact source tree of every embedded library. The ONNX and hf-xet
workflow identities also use branches; the revision checks matched the
[ONNX](https://github.com/onnx/onnx/blob/e1ac8e74b620bbdc7ba07f0440806bd93f651a28/.github/workflows/create_release.yml)
and [xet-core](https://github.com/huggingface/xet-core/blob/3ff166d55c89838e4600715e9c304f4d0f42cacf/.github/workflows/release.yml)
release tag commits. No upstream jobs were run.

Use the [same offline verification command](#dev18-mac-publisher-verification)
with `--native` and the additional PyPI records. The verifier checks the
reviewed signer list, not the publisher labels in the responses. It
preserves the seven known gaps for this exact lock. Refresh those
observations separately through the [PyPI Integrity API](https://docs.pypi.org/api/integrity/).
A zero exit means the evidence check completed, not that every wheel was
attested. With both portable scanners included, 19 positive checks passed
before and after 19 wrong-identity and 19 altered-signature controls were
rejected. The original six-entry result was unchanged.

    expanded result SHA-256  3bb0c1f73ef940733992f0ca20d82ecd2bcc9b706f8f9864d120f026e0e9f44d

The 151 members are covered by their enclosing wheel digests, not 151
independent build attestations. No license, native vulnerability or
redistribution decision follows from these counts.

### Mac YARA library comparison

22 December 2026 · [Offline comparison result](../results/mac-bottle-dev19.json).
The libcrypto in the pinned macOS ARM64 yara-python 4.5.4 wheel matches
the body of the library in Homebrew's OpenSSL 3.5.0 ARM64 Sequoia bottle.
**The files do not have the same whole-file digest.** This comparison
supports a common build, not a claim about how the wheel was produced.

The reference is the `arm64_sequoia` SHA-256 from the
[Homebrew formula at fb5804c](https://github.com/Homebrew/homebrew-core/blob/fb5804c29b3c7b101c090a657d091e4e214c168e/Formula/o/openssl%403.rb).
The bottle's SPDX record identifies the same OpenSSL source archive
digest as the formula. Its license text is byte-identical to the
[OpenSSL notice already included](../LICENSES/OpenSSL-3.5.0.txt).
Neither the source archive nor a compiler was used to reproduce the build.

* Both files are 4,718,192 bytes. LLVM's load-command listing showed
  the same Mach-O UUID. The install name differs, as do the associated
  command size and total command size. The shorter header has zero padding.
  The check compares all other header fields and load commands.
* Bytes from offset 1,672 up to but excluding 4,663,520 match exactly,
  including the code section. The remaining 54,672 bytes form the
  code-signature region. It differs and was not authenticated by this
  test. Both complete member hashes are pinned independently.
* The check rejected changes to a header field, install name, padding,
  first code byte and last compared byte, and rejected the wrong archive.
  A second comparison under network denial reproduced the same result.
  Neither library was loaded.

To reproduce, separately obtain the [public bottle](https://ghcr.io/v2/homebrew/core/openssl/3/blobs/sha256:7bbac0e84510570ec550deee1dce185569917378411263a9d1329ae395f52d70)
as data, not an installed package. The registry may require anonymous
pull authorization. Use the reviewed release environment and wheel set:

    python3.12 -IB tests/mac_bottle.py BOTTLE.tar.gz MAC_WHEEL_DIRECTORY

The [check](../tests/mac_bottle.py) reads only the pinned archives and
notice. It is specific to these files, not a general executable verifier.
The 3.5.0 reference makes the [patch review](#bundled-native-libraries)
more important. It does not show that affected functionality is reachable
through MAVRIS, or resolve the other native dependencies.

### Dev20 packaging

22 December 2026 · unsigned private preview. Verify the SHA-256 for
the archive matching the host before extracting. The change concerns
worker supervision, not a scanner or dependency upgrade.

    source                c5ec60c51133c91fa2c23b6f3928e316e3965d0b7b55d600d4ee49d696d5ecfc
    wheel                 6bb0d663cd670ab0e8e96a2e3a555c7a01a81817d15874062fc51f4ae4b7c67a
    setup.py              7a40055574044972c991d468f46dc3a80db0e6703397994875366108d7909e2c
    SHA256SUMS            bb4c0ed5e723e8aa4fdd8494f116458e0764d11b24c970ed9298a2fd8d033ea4
    macOS arm64 archive   0808cfd4aa48000ac12e2da8c1ee85755089c179f0a274536631310ea471e75b
    Linux arm64 archive   76d8fc3057bb0e8052279b42c1c92dfb3b5ab23fadfc5b9e5b17671b5df79d3a

The latest installer adds a Python network guard in offline mode.
All 212 entries verified and the six inventories are byte-identical to
the preceding notice refresh. The scanner wheel and sdist are unchanged.

**Superseded notice refresh from d1c070d.** For reproducing tests only.

    setup.py              9e88501ff8f1c6f52fd04b6b3bf13b6793ee52a964adf7f84edf642cdcac5fab
    SHA256SUMS            e387b0e008e7ff3b1d3c62e3fd45b65007794c7de6375915a20e1546dd676a06
    macOS arm64 archive   483f86dc9d72e8a196594a67d442ab32ab3fca215a6ebca944d51bea077be755
    Linux arm64 archive   bb639c08a572456385a4b65ce992c9224bdb18e68a9fbfceb141d11129b7dc45

The notice refresh included refreshed SBOMs and the Mac bundle
adds the upstream libquadmath text. All 212 manifest entries verified.
The 97 dependency advisory results were unchanged. No code, wheel or
source distribution changed during this notice update.

**Superseded archives from a55b3db.** For reproducing the earlier tests
only. Do not mix the following digests with the new files.

    SHA256SUMS            85647020a8887e2de09cf37d37a05d84aae3e4df54be504b95ded7c9be95a2d3
    macOS arm64 archive   3c5ad19f4923bf901ddeea46f1e51e657f24ee325a0713597fc77305c55255a9
    Linux arm64 archive   f48ef7b461ec798cdef6983e61ae8126dec10dd3e39d8c9a6cba25abc5769175

The source and wheel passed the package content checks. All 211 manifest
entries verified. The same December advisory snapshot reproduced the
dev19 results for 97 pins. This does not resolve native patch status
or redistribution rights.

### Mac SciPy library comparison

The three runtime libraries in the SciPy 1.18.1 Apple Silicon wheel
match the bodies of the corresponding libraries in the Homebrew
**GCC 13.4.0, ARM64 Sonoma, rebuild 4** bottle. The comparison covers
code and data, not just version strings. None of the three complete files
is identical. The [machine-readable results](../results/mac-scipy-bottle-dev20.json)
include both sets of SHA-256 digests and exact byte ranges.

| Library | Matched bytes | Other than signature regions and header sizes, what differs? |
|---|---:|---|
| libgcc_s.1.1.dylib | 145,824 | Install name. The single-slice container prefix matches. |
| libgfortran.5.dylib | 1,866,768 | Install name, two loader-relative paths and removal of the corresponding search path. |
| libquadmath.0.dylib | 341,864 | Install name. |

The [reference formula](https://github.com/Homebrew/homebrew-core/blob/cd5d1cfa7c8f16545c3c14e3d7607c960c890be1/Formula/g/gcc%4013.rb)
pins the bottle and GCC source archive. The bottle's SPDX record names
the same source archive digest. Homebrew also applies a
[Darwin patch](https://github.com/Homebrew/homebrew-core/blob/cd5d1cfa7c8f16545c3c14e3d7607c960c890be1/Patches/gcc/gcc-13.4.0.diff)
that touches all three runtime trees, including libquadmath build files.
A pristine GCC tarball alone does not describe these inputs.

| Reference | SHA-256 |
|---|---|
| Formula | 1c3595ba11bd6b8080e43a8f0d5099c520eb71034ca8f8d0cf987034b1fb7b6b |
| Darwin patch | 60b22ae7f5f78b41e12c51d8c6e99ba933a7e124454fe8cdbff7200505167949 |
| [Bottle](https://ghcr.io/v2/homebrew/core/gcc/13/blobs/sha256:f2db2c23a0aacfde2469ff19581157974a3c4dbacf9ebe4120589b50b3c7f29b) | f2db2c23a0aacfde2469ff19581157974a3c4dbacf9ebe4120589b50b3c7f29b |
| [Upstream component license](https://github.com/gcc-mirror/gcc/blob/99677969d463d75a562f94460ea75e9f6a016b4f/libquadmath/COPYING.LIB) | 32434afcc8666ba060e111d715bfdb6c2d5dd8a35fa4d3ab8ad67d8f850d2f2b |

**What the Mac installer includes.** The original SciPy notice remains
intact. Its [filename pattern](#scipy-runtime-notices-on-apple-silicon)
does not cover the dylib. The Mac archive separately includes the
[unaltered libquadmath license text](../LICENSES/GCC-13.4.0-libquadmath-COPYING.LIB)
from GCC 13.4.0. The inventory and CycloneDX component record its source,
digest and limited scope. The source tree's
[quadmath.h](https://github.com/gcc-mirror/gcc/blob/99677969d463d75a562f94460ea75e9f6a016b4f/libquadmath/quadmath.h)
references Library GPL version 2 or later; the component's COPYING.LIB
contains LGPL 2.1. Do not assign the whole compiler's runtime exception to
this library by default. Per-file rights, corresponding source, relinking
and redistribution obligations still need review before release.

**Reproduction.** Obtain the pinned bottle as data, not an installed
compiler. Run the [offline comparison](../tests/scipy_bottle.py) in the
release review environment with the locked Mac wheels:

    python3.12 -IB tests/scipy_bottle.py BOTTLE.tar.gz MAC_WHEEL_DIRECTORY

The check verifies the archive hashes before parsing, compares the
reviewed Mach-O command differences and all bytes through the start of
each signature region, and rejects nine synthetic changes across the
three pairs. It does not authenticate code signatures, rebuild GCC,
execute either library or prove the exact compiler used to build SciPy.

## Dev21 packaging

22 December 2026 · Source preview. These SHA-256 values identify local
test builds, not signed downloads. The source and wheel allowlist checks
passed and all 212 listed review files matched their recorded hashes.
The native redistribution gates remain open.

| Artifact | SHA-256 |
|---|---|
| Source distribution | `ae741cfe160599fc55b594e2bb5f26a263792f6c27ac7468d7c13c6357a424ed` |
| Wheel | `5b8647addd1fae20c1c4a48193c83bed0385a0479308048112c833dc0d73ce19` |
| Setup script (checkout) | `fc22268a42b17ead5f0baa377a86627008f224c93b58c05e87566b0adf29ad6a` |
| macOS ARM64 experimental archive | `e91f9667624e162598a27062e6015c280d03fafd3a2720e59de57057689eed64` |
| Linux ARM64 experimental archive | `3ca10dee5ba2f78077d683b11937c67fc8f4e4705d2d8b1eed4b9ff892ffd436` |
| Review SHA256SUMS | `2f431f360af635759bafd1a0786f45dc9c2efd4aa6d00e83d75f0e0172e0b2fd` |

## Dev22 packaging

22 December 2026 · Source preview. Local test artifacts only. All 212
review manifest entries matched. The wheel and source allowlists passed.
These digests identify builds, not a publisher signature.

| Artifact | SHA-256 |
|---|---|
| Source distribution | `06d500746b2b78ca1e00c8cc3497c150bcab7505761014bcab05274b081a8eec` |
| Wheel | `c135e4c997ec1152f75e9c12fc5d3e1ecdc3d604cd3280ef15ccf1ee868aacec` |
| Setup script (checkout) | `23516c7a9c4bc99a2b00dc4ea88aa4146b035e2000fee2e4ff6e1fd5881c227a` |
| macOS ARM64 experimental archive | `b7e4d9c5f8547cea674ef5a72bc5c1c0dee61d23537fbc07c8dfea5c18e1714c` |
| Linux ARM64 experimental archive | `a605aa28aa993bac28876163f7b10c2a06163bca3c9cef4b653b202e62404a7e` |
| Review SHA256SUMS | `26784122688e935c5c28de0c75bdc6e72b043bff4af7090b635c8dae31b04798` |

## Dev23 packaging

22 December 2026 · Source preview. Private test builds, not signed downloads.

### OpenSSL notice in cryptography

Static inspection of the four locked cryptography 51.0.1 wheels found
the same OpenSSL 4.1.1 marker in their native extensions. These are the
macOS and Linux ARM64 targets and the Linux and Windows x86-64 candidates.
The [review tool](../scripts/release_evidence.py) requires the exact wheel
digest, member path, member digest and marker for each target.

The [4.1.1 license](https://github.com/openssl/openssl/blob/e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39/LICENSE.txt)
matched the upstream Git blob `49cc83d2ee29d13453188217f0e4edd70c7f842f`.
It has the same bytes as the [existing text](../LICENSES/OpenSSL-3.5.0.txt),
SHA-256 `7d5450cb2d142651b8afa315b5f238efc805dad827d91ba367d8516bc9d49e7a`.
The version-specific source link and digest are recorded against each
extension in its inventory and CycloneDX reports. Both ARM64 archives
contained that exact text. This comparison does not identify build options,
patches, other linked components or binary redistribution rights.

The exporter now compares the final copies of the application license and
notices with **their own** wheel paths. This prevents a different notice
from passing merely because its digest exists elsewhere in the package.
The release suite passed 25 tests, including wrong member, marker, package
and notice controls. The wheel and source allowlists passed. Six XML SBOMs
validated and all 212 review manifest entries matched.

The [December 22 OSV export](#dev17-advisory-comparison-against-release-inventories)
was checked against all six new inventories and locks. Of 97 distinct
Python package/version pairs, 27 had relevant records, none matched an
affected range and none were ambiguous. The remaining 70 had no active
record. This does **not** clear native libraries. Output SHA-256:
`a58f3907b181cdbd737f2debdaec8a67ab060967ebe34de91855d983efde54e2`.

| Artifact | SHA-256 |
|---|---|
| Source distribution | `47d426851b1c788a738bb8039939ebd49eb7cc8a1c5a8ea8c3594b0af71e33e1` |
| Wheel | `8b2766e8573351632b43d1ddd823a03204f87c77a46472fed21d6dd309422cd7` |
| Setup script (checkout) | `d02427d4016b10d54e019c5afa8f0d73a9bfb5714224365917a7f72006808fe7` |
| macOS ARM64 experimental archive | `5069793885a6ec084d9f1bedce7e87f196fc46179460b612dba8c2802bfa3dc0` |
| Linux ARM64 experimental archive | `4cccc47a60d856e5474ffbc481e947da62e85360464be42829fa8848144d9686` |
| Review SHA256SUMS | `728adcb304c692849c63ae56734c94b8558fc0ed2911526554411eec8de804b4` |

## Dev24 packaging

22 December 2026 · Local builds only. Source and wheel allowlists passed.
Six XML SBOMs validated, and 212/212 review manifest entries matched.
The [December 22 advisory comparison](#dev17-advisory-comparison-against-release-inventories)
against all six inventories and locks again returned zero matches and zero
ambiguous versions across 97 package/version pairs. Only 27 had relevant
records. Result SHA-256 `c719e79412fcade8fe36bc02f4b8c6fd64ce105560d19bf7ac0db868137e07b7`.
The native review remains open. These are unsigned test builds.

| Artifact | SHA-256 |
|---|---|
| Source distribution | `c51d4e12c0be756cc0db030e29da561824ebc55a4a562a948d7a486271747d69` |
| Wheel | `0b871d48b93ecbc31ba750061657c6374b4a52aacdf0a171c8332aaf34f9b9f5` |
| Setup script (checkout) | `132af4521eeb966e4aff7945567e836ff13e2302cf789abcb7648dcff22e0c8c` |
| macOS ARM64 experimental archive | `bfd05bf831ecb3ec11dd84d0ec9026f40d6d81f070e639cfd7f908d018716ccb` |
| Linux ARM64 experimental archive | `98a20dbd44de287f24db0de889cb4cd4389c790070fc37da182d675fb552c295` |
| Review SHA256SUMS | `f85182fb269ee17f9d0f1c54ef3cbd874129f149651c88d441758f1a55c6b481` |

## Dev25 packaging

22 December 2026 · Unsigned test builds only. The source and wheel allowlists
passed, six XML SBOMs validated and all 212 review manifest entries matched.
The installed launchers share one entry point; the historical checkout
symlink is not part of either package. Native review remains open.

| Artifact | SHA-256 |
|---|---|
| Source distribution | `a18f79ec308e91282d69874b8a632fe443a263aadcdcbf19525f1c3a3bd6430a` |
| Wheel | `5db30e5da5fda6b7f18ce5343319609f099aaa3a777de3a650f4f9401a84e610` |
| Setup script (checkout) | `4b53af2a9223febeb0cdafceb3daf57a97d4e31847ccd7f9fb311ce17f0c8d49` |
| macOS ARM64 experimental archive | `79d98f22abe0054179b01cfee017bac4872c7ca51f60870a9b388a0c4324509b` |
| Linux ARM64 experimental archive | `bf192b680814a4c516512528286f0e832985cf153655e6ff87733d8dd3da2563` |
| Review SHA256SUMS | `b19458d5b91d7a0e2f97c82b5a859b8936882d0bc36a6c90b5106afa6c342ac6` |

## Dev26 packaging

22 December 2026 · Unsigned test builds only. The CRC32C notice refresh
supersedes the archive and manifest hashes below. The application wheel,
source distribution and setup script are unchanged. Six XML SBOMs validated
and all 213 review manifest entries matched. All 27 release tests passed.
Both ARM64 offline setup tests verified the archive contents (227 Mac and
226 Linux entries), both launchers, a synthetic scan and removal. The Mac
test does not trace every network attempt by installer descendants.

| Artifact | SHA-256 |
|---|---|
| macOS ARM64 experimental archive | `1815bf16ae9f03ac59d9da68d76811dc817571a239e3fe463221a081a8fd0847` |
| Linux ARM64 experimental archive | `658f9ac0f4db7744418f115972d0ecb29f297146f5379502b87f5d297e55886b` |
| Review SHA256SUMS | `5f9d26ef80ec80614bf11b1cc76b2e02bdf37723686ed9cc9946b80e215d9888` |

### Mac companion libraries

The [native import check](#native-import-evidence--dev6) now follows direct
`@loader_path` references within each pinned Mac wheel, without consulting the
host loader. It rejects missing or ambiguous targets, paths outside the
wheel, unreviewed external names and libraries with no path from an extension.
It records the target member and SHA-256 for each accepted internal reference.

The 159 native member paths and digests agreed with the dev26 Mac inventory.
Of 237 direct imports, 232 named 13 distinct system libraries or frameworks
and five resolved to bundled files:

| Importer | Bundled library |
|---|---|
| SciPy ODR extension | libgfortran |
| libgfortran | libgcc_s and libquadmath |
| YARA Python extension | libcrypto |
| Google CRC32C extension | libcrc32c |

Each of the five files now has a notice reference in the Mac inventory and
CycloneDX reports. This does not resolve SciPy's libquadmath notice scope,
establish runtime loading or identify all statically linked components.
Two network-denied runs over the four target locks produced the same JSON
SHA-256: `7df12d16db15f7699cc84c677addd1aa51b953153de3d191a8af2268d251e0b0`.

### CRC32C source notice

The Mac google-crc32c 1.9.1 wheel includes the Python wrapper's license.
The [wrapper source](https://github.com/googleapis/google-cloud-python/tree/bcd86daa8d18df77ecf9f05d1538a8ccc81b9b10/packages/google-crc32c)
pins the CRC32C submodule at `02e65f4fd3065d27b2e29324800ca6d04df16126`.
Its [Mac build script](https://github.com/googleapis/google-cloud-python/blob/bcd86daa8d18df77ecf9f05d1538a8ccc81b9b10/packages/google-crc32c/scripts/osx/build_c_lib.sh)
requests a shared library. The [CMake project](https://github.com/google/crc32c/blob/02e65f4fd3065d27b2e29324800ca6d04df16126/CMakeLists.txt#L6)
declares 1.1.0 at tag 1.1.2. That explains why the filename alone cannot
identify the source revision.

The Mac test archive includes the unmodified [BSD-3-Clause notice](../LICENSES/CRC32C-1.1.2.txt)
for The CRC32C Authors. Its bytes match the [upstream text](https://github.com/google/crc32c/blob/02e65f4fd3065d27b2e29324800ca6d04df16126/LICENSE)
(Git blob `8c8735cf123cee0e410583fe9af785cb424b835b`). The generator checks
the exact wheel, library and notice digests. This is source attribution,
not independent proof of the binary's build or redistribution clearance.

### Original dev26 record · archive and manifest hashes superseded

22 December 2026 · Unsigned test builds only. Source and wheel contents
passed the allowlist checks. Six XML SBOMs validated and all 212 review
manifest entries matched. These checks do not clear native redistribution.

| Artifact | SHA-256 |
|---|---|
| Source distribution | `174cbcdeb9cfc33834998330ca1d28b1d40c370c295be8b01584776c012fbb66` |
| Wheel | `a6a296532e70cdf941f6bd94be3454e06ec5000731505640b0502a81f29669b8` |
| Setup script (checkout) | `13aa71eb4ac6724b277fb37e4ee30452b4fd17d20336b6c79394a6177259362f` |
| macOS ARM64 experimental archive | `113d57eeee5c02899bdb6fe8b615e6bec3f55f9ba65cfdfc4714dc1793311c3d` |
| Linux ARM64 experimental archive | `dd8de0bb4cec6c9a4e4711d59dc3db6d7ff23a8754f985e511e0dd58ac65d69f` |
| Review SHA256SUMS | `edf1ecdd841bf183942195afba167c912e2a154c24b74abe1e317fc0ac263ad1` |

### OpenSSL advisory comparison

**Keep the binary release on hold.** Both YARA and cryptography carry
OpenSSL markers within published advisory ranges. This check is separate
from comparing Python package versions against OSV. It does not show
that a particular operation is reachable through MAVRIS or that an
incident occurred.

22 December 2026 · [Current matches and member digests](../results/native-advisories-dev40.json).
Counts are per version marker, not per installation or unique issue.
Severity comes from OpenSSL.

| Pinned component | Version marker | Entries checked | High | Moderate | Low |
|---|---|---:|---:|---:|---:|
| Mac ARM64 yara-python libcrypto | [3.5.0](https://openssl-library.org/news/vulnerabilities-3.5/) | 76 | 3 | 11 | 62 |
| Both Linux yara-python libcrypto files | [1.1.1w](https://openssl-library.org/news/vulnerabilities-1.1.1/) | 68 | 2 | 2 | 32 |
| cryptography extensions in all four inventories | [4.1.1](https://openssl-library.org/news/vulnerabilities-4.1/) | 19 | 0 | 0 | 3 |

The [22 December advisory](https://openssl-library.org/news/secadv/20261222.txt)
was corrected after the [first comparison](../results/native-advisories-dev35.json).
The revised upper bound for CVE-2026-121481 is **4.1.2**, not 4.1.1.
This adds one Low match for the cryptography wheel in every inventory.
The other two ranges and all wheel digests are unchanged.

**Mac release decision for the three Low matches.** The required
conditions are absent from the following reviewed dev40 paths. This
is a scoped applicability finding, not a patch claim or a waiver for
other uses of the same libraries.

| Advisory | Condition | MAVRIS use |
|---|---|---|
| CVE-2026-95690 | DTLS handshake reassembly | Registry and wheel downloads use HTTPS over TCP. Offline pack verification uses no transport. |
| CVE-2026-120664 | Certificate callback accepts an invalid RFC 3779 extension | Neither client supplies a custom verification callback. The [CPython 3.12.16 callback](https://github.com/python/cpython/blob/v3.12.16/Modules/_ssl.c#L2957-L2979) preserves verification failures. The pack verifier does not use a certificate chain. |
| CVE-2026-121481 | A very large input passed to the affected OpenSSL encoding operation | Not in the 3.5 host range. The [pack verifier](../signatures/verify.py) uses a raw 32-byte public key, a 64-byte signature and at most 16 KiB of manifest bytes. It does not call that encoder. |

The [loopback test](../tests/https_cli.py) exercised the installed
registry client and the checkout installer's wheel collector on macOS
27.3 ARM64 with Homebrew CPython 3.12.16. Both standard and private
trial environments accepted two valid responses and rejected four
invalid connections each (wrong issuer or hostname), before sending
an HTTP request. The test substitutes local TCP destinations and
synthetic trust roots, not the TLS implementation. It does not send
malformed certificates or test the advisories directly. Run
`python3.12 -IB tests/https_cli.py` from the installed review environment.

The trial omits the standard YARA libcrypto member. Its remaining host
and cryptography markers still require review on any new dependency,
interpreter or application path. No inference about third-party
scanner internals follows from the HTTPS tests. Prefer patched builds
when available; do not replace individual libraries in a deployment.

For Mac review, prioritize [CVE-2025-15467](https://openssl-library.org/news/vulnerabilities-3.5/#CVE-2025-15467),
[CVE-2026-45447](https://openssl-library.org/news/vulnerabilities-3.5/#CVE-2026-45447)
and [CVE-2026-84782](https://openssl-library.org/news/vulnerabilities-3.5/#CVE-2026-84782).
The latter two ranges also include 1.1.1w. Determine patch status and
applicability from build evidence or qualify a replacement before release.
The Mac YARA reference is to libcrypto, not an entire OpenSSL installation.
Some entries may concern other components. The Windows YARA candidate has
no reviewed OpenSSL marker and is **not assessed** here.

To reproduce, save the three linked OpenSSL series pages as raw HTML named
`3.5.html`, `1.1.1.html` and `4.1.html` in a separate directory. Run in the
release review environment against the four generated inventories:

    python3.12 -IB scripts/native_advisories.py REVIEW_DIRECTORY VENDOR_PAGES

The [offline checker](../scripts/native_advisories.py) pins each page's
digest and record count. A changed page requires review, not a silent
refresh. It checks the target lock, wheel, member and recorded marker.
Ranges include the lower bound and exclude the upper bound. An exit of
20 indicates a range match, 30 an incomplete comparison and 0 no matches
within scope. These are review-tool statuses, not model decisions.

The current run returned 20 twice with identical results (SHA-256
`bc08f1df48e8bcbeec56474e424f5d929da3735c8fb66713afdea46f4a6ff746`).
The superseded snapshot returned 30 without output. All 51 release tests
passed. The corrected vendor advisory had SHA-256
`4e036c2a868fd0ca0f5618476877f2e48ac9f4df8f1d06df000f55feb3fecbe3`.

### Separate host library check

For a known local OpenSSL 3.5 library, append
`--host-libcrypto PATH SHA256` to the comparison command. Supply a
reviewed digest independently. This optional check reads one regular file
of at most 16 MiB and requires one distinct recognized marker. It does not
load the library. Keep the combined output local. A different digest,
ambiguous markers or unsupported series stop the comparison with exit 30.

The [Mac worker snapshots](#dev35-mac-yara-replacement-trial) showed
a separate Homebrew library in both environments. Its file marker was
3.5.10. Two of 76 advisory ranges matched, both Low, the same two issues
described above. The comparison ran twice with matching output, and a
wrong digest returned 30 without output. This file is not part of either
wheel. Replacing YARA alone cannot address a host library update.

### Earlier dev26 snapshot

The [earlier result](../results/native-advisories-dev26.json) covered
74, 66 and 16 entries for 3.5, 1.1.1 and 4.1 respectively. The then-zero
count for 4.1.1 has been superseded. To reproduce it, use the historical
checker and its matching snapshot, not the current checker.

The network-denied run returned 20. Two identical positive controls
surrounded five rejected inputs: altered marker, missing native member,
wrong platform wheel, missing package and modified vendor page. Each
returned 30 without a partial result. The release suite passed 29 tests.
Result SHA-256: `b6156519e7d8edf51ba373860a833f5c0b67612d2f7f3ee908d13891687e9bfc`.

### YARA module observation on ARM64

The [OpenSSL comparison](#openssl-advisory-comparison) asks which versions
appear in the wheels. A different question is whether YARA rules request
optional modules when scanning. The [module control](../tests/test_yara_review.py)
uses the installed [YARA callback](https://yara.readthedocs.io/en/stable/yarapython.html)
inside the scanner sandbox to count those requests.

On 22 December 2026 the dev26 wheel passed all seven YARA review tests
on Apple Silicon (macOS 27.3, Homebrew Python 3.12.16) and in a Debian 13
ARM64 container (Python 3.12.13). Both used the locked yara-python 4.5.4.
Each run required a working isolation probe and matching dependencies.

| Inert control | Rule hit | Module callback |
|---|---|---|
| Test-only math rule, before and after | Yes both times | math both times |
| Bundled Radar rules, plain input | No | None |
| Bundled Radar rules, two text markers | One template rule | None |
| Restricted literal rule, one of two markers | No | None |
| Restricted literal rule, both markers | One fixture rule | None |

The production profile rejected an added module import before compilation.
No third-party rule was approved or activated in these tests. To repeat with
a reviewed installed wheel, from the checkout run:

    MAVRIS_TEST_WHEEL=1 /path/to/venv/bin/python -IB tests/test_yara_review.py

This test compiles the digest-checked Radar rules and one representative
literal rule in a dedicated probe. It does not instrument every production
scan. A YARA module callback is **not** a trace of dynamic library loads
or OpenSSL calls. These results do not clear any advisory or establish
whether the vulnerable code is present or reachable.

## Dev27 packaging

22 December 2026 · Unsigned test builds only. The source and wheel passed
the content allowlists. All six XML SBOMs validated and all 213 review
manifest entries matched. The native advisory comparison against the new
inventories returned 20 and reproduced the [dev26 range matches](#openssl-advisory-comparison)
byte for byte. No dependency pins changed. Binary release remains on hold.

| Artifact | SHA-256 |
|---|---|
| Source distribution | `48666e3f56dbc0ab481885c5dc8e4fc9c30551673158770782e501c5a07e8366` |
| Wheel | `bfdc094f440ef228286d359074c9bed0467ebefd157e00ec5efbd7db27676ae2` |
| Setup script (checkout) | `97a8ba5e21c7f53fec3ace3d0678299c992283a42d4271785868ffbbb5e5db57` |
| macOS ARM64 experimental archive | `9ac81749dd83e9e54cfebbf4b24e7fb58a117d246c5afe0113dbdf30c0384be5` |
| Linux ARM64 experimental archive | `f41225c579626b5bb363f527e1174388658b3639c46829d755fe17c2e173a73b` |
| Review SHA256SUMS | `268a17ef90af91e8a22d7bdc56057a8d33c27e651e57d0c10c4b4f82e6c59c69` |

## Dev28 packaging

22 December 2026 · Unsigned test builds only. Source and wheel allowlists
passed, six XML SBOMs validated and all 213 manifest entries matched.
The [OpenSSL review](#openssl-advisory-comparison) returned 20 and reproduced
the earlier comparison output. The template fixes do not change scanner
dependencies or resolve native library advisories.

| Artifact | SHA-256 |
|---|---|
| Source distribution | `fb928a7cbf8bddad52a6aca984b411c8a3371f5102a2deecfec37a9c00bcf447` |
| Wheel | `873736af512e442012bbaa5fe7fc83e3bf48f52a5f37d81e12a24c989575a5ac` |
| Setup script (checkout) | `21d8a5abfa9bfe0ee7650e42b9c744b553efa5c1d5d96b9160bf1df13d746645` |
| macOS ARM64 experimental archive | `15a10ea664d8bc8a252a4650b75c77b5c293f47d54ddf22b3ed5bb0a558418c5` |
| Linux ARM64 experimental archive | `c47e48af7da8c7048191154b3bb7cd1b439d645a192f8ccbfaf5df957b6526ee` |
| Review SHA256SUMS | `70744b5fa1346c385c535af403fd2d896bde6afcc4cd4c29bb9dd8bbf019c9a5` |

## Dev29 packaging

22 December 2026 · Unsigned test builds only. Source and wheel contents
passed their allowlists. Six XML SBOMs validated and all 213 manifest
entries matched. The [OpenSSL comparison](#openssl-advisory-comparison)
returned 20 with unchanged advisory results. The source context check
adds no dependencies and does not resolve native library advisories.

| Artifact | SHA-256 |
|---|---|
| Source distribution | `05dd1c54d006b2d4a0c65104c24cfcbfdaa888690ee76e85a814fa0021b963be` |
| Wheel | `657c7f8374a674410bbeab80d959684ca9a4c4fd6664856814d068e2ca00e459` |
| Setup script (checkout) | `f189ecdca10201c1baf44f6f45525f682cca69fb2f7cf76cc077da423c1690ff` |
| macOS ARM64 experimental archive | `66952a297fbf3d8370459136c990b75731b96db527e4c8158b028bbd07a82b3c` |
| Linux ARM64 experimental archive | `e9fde0198ee14ee0e1831c5fa50a20171e88630fa711e6ad81caf8a33cc23914` |
| Review SHA256SUMS | `ee444af7e5c93295c26deeedcddd087b5333c1a437bcde52b3a8fc83246d5e3e` |

### Mac runtime image checks

22 December 2026 · The isolated dev29 worker loaded **YARA's bundled
libcrypto** for each of three inert inputs on Apple Silicon. A separate
Homebrew libcrypto was present in the same processes. Checking the host
installation alone would miss the bundled copy. Keep the
[advisory review](#openssl-advisory-comparison) open. Loading the library
does not show that any specific function ran.

| Fresh sandboxed process | Wheel images at final snapshot | Bundled companion libraries present |
|---|---:|---|
| Python source comment | 4 | YARA libcrypto |
| Single-tensor GGUF | 9 | YARA libcrypto |
| Single-tensor Safetensors | 9 | YARA libcrypto |
| Direct imports, positive control only | 12 | All five [Mac companions](#mac-companion-libraries) |

[Recorded images](../results/mac-images-dev29.json) · [Probe](../tests/native_images.py).
Use a fresh disposable Mac ARM64 wheel installation from the same checkout,
with the matching, verified release inventory. Run from the checkout root:

    /path/to/venv/bin/python -IB tests/native_images.py /path/to/macos-arm64/inventory.json

The probe checks 159 installed native files against inventory before and
after the run. It rejects a changed digest, an unlisted test image and a
same-named external test library. Each child uses the installed scanner
profile and a fixed fixture or control. The probe compares dyld snapshots
before and after the operation. Two runs produced identical JSON. The
Homebrew version shown is a directory label, not a verified patch level.

These snapshots do not capture transient loads between observations,
statically linked code, symbol binding or all system libraries. The control
imports do not represent a scan. Absence of the SciPy and CRC32C companions
in these three scans does not justify removing them or their notices.

## Dev30 packaging

22 December 2026 · Unsigned test builds only. The podcast card is a
local SVG. The player opens only when the reader follows the link.
Source and wheel contents passed their allowlists, six XML SBOMs
validated and all 214 manifest entries matched. The
[OpenSSL comparison](#openssl-advisory-comparison) returned 20 with
unchanged advisory results. No scanner dependency changed.

| Artifact | SHA-256 |
|---|---|
| Source distribution | `732592c75686fe2f236cc91dc6f2e0f05cd3c5015ee2c8dbf336729637c224df` |
| Wheel | `40ba5f456b63b7afa3770f3f2bf1096f462002eec9adb8d989be95dbfe00e870` |
| Setup script (checkout) | `fc741609bf60424cf8292236cb8b66a943c4241dc9bf34e4fe25403d5201ed37` |
| macOS ARM64 experimental archive | `702472547faa88d8b3a605fe59464b4e99292603a5913dab6e8a8a5426dc962a` |
| Linux ARM64 experimental archive | `89cbcb98abc54a9b3469c9fe6c624fd9d68eff5c6396c15aa2730750569d0a07` |
| Review SHA256SUMS | `214d7417358bc2020bdaa8fe75dec22ba0be36daba16b05019b0b02ccf67e207` |

### Mac YARA wheel alternatives

22 December 2026 · Switching from the pinned macOS 15 Apple Silicon wheel
to the macOS 14 build would **not** remove the OpenSSL 3.5.0 marker.
Both extensions name their bundled libcrypto in the loader commands.
The library digests differ. This is not a determination of patch status.

| CPython 3.12 wheel | Native files | Direct dependencies of the YARA extension |
|---|---:|---|
| macOS 14 ARM64 | 2 | libSystem, bundled libcrypto |
| macOS 15 ARM64 (pinned) | 2 | libSystem, bundled libcrypto |
| macOS 14 x86-64 | 1 | libSystem |
| macOS 15 x86-64 | 1 | libSystem |

[Wheel sources, exact hashes and header results](../results/mac-yara-candidates-dev30.json).
The four Mac filenames and hashes came from [PyPI's yara-python 4.5.4
file list](https://pypi.org/project/yara-python/4.5.4/#files). Two offline
passes over the verified wheels produced identical results. For each native
member, the comparison used the [marker reader](../scripts/crypto_markers.py)
and [Mach-O checks](../scripts/native_links.py) on LLVM private headers
for the declared CPU, excluding a library's own install name. Both Intel
extensions lacked the reviewed version marker. Neither a missing marker
nor a shorter import list establishes the absence of static code or the
availability of equivalent scanner features. No candidate was installed
by this comparison. The runtime lock and Intel support status are unchanged.

The release suite passed 29/29, including CPU mismatch and unsupported
CPU controls. The default remains ARM64. The four-lock native review
reproduced the [earlier import inventory digest](#mac-companion-libraries).

## Dev31 packaging

22 December 2026 · Unsigned test builds only. The README now explains
the security limits beside the podcast. Source and wheel contents passed
their allowlists, six XML SBOMs validated and all 214 manifest entries
matched. The [native advisory review](#openssl-advisory-comparison)
remains open. No scanner dependency changed.

| Artifact | SHA-256 |
|---|---|
| Source distribution | `207d44dded289817e56a0f502c1b125d5ed37db4b6d12a1a05842a5889b93ced` |
| Wheel | `d790f88b9136e2bab7bf61f618a62691562f1c8a633adfe2c8e3019db73fda12` |
| Setup script (checkout) | `ec1fdc553916b9342700b118e5bbae42a1bc67bdab29cb3d8dee1f87478127df` |
| macOS ARM64 experimental archive | `250a6ba47040e129117fcaa0fe84b2ff098505ace4d0a510d7a6cd3eb3a0f306` |
| Linux ARM64 experimental archive | `42a03ae0682ee603994a419e127803c668aca108b785512c7f2ac4901a6855a7` |
| Review SHA256SUMS | `279dc3d98f3a9e9f44ea17688e12cf1275831a5bc9b53f808a60fa220788ca85` |

### Dev31 rebuild and privacy check

22 December 2026 · A second build from a clean Git export of f678619
used the same Apple Silicon host, build environment and locked wheel
inputs with network access denied. It reproduced the source distribution
and wheel byte for byte. Of 214 outer manifest entries, 200 matched. The
12 CycloneDX JSON and XML files differed only in serial number and
timestamp. The two offline archives differed in content only in the
JSON SBOM and the inner manifest reflecting that change. The full set is
**not** byte-reproducible. This comparison does not establish independent
build provenance or cross-host reproducibility.

The [release check](../scripts/private_review.py) read each build without
extracting or running the archived files. For the original candidate:

    python3.12 -IB scripts/private_review.py --artifacts evidence/review92 \
      279dc3d98f3a9e9f44ea17688e12cf1275831a5bc9b53f808a60fa220788ca85

Use a trusted checkout and the independently recorded digest for the exact
build under review. The second local manifest digest was
`87932b7066514d4b965710b4213ce74dbb52056118cc5cbdba44c4af8ec220f6`.
This mode complements the package allowlist and Git history checks; it
does not run them. Never use a digest from an untrusted archive as proof
of origin.

Each pass verified the outer file set, both inner manifests, the bundled
wheels against the application pin and platform locks, and the bundled
inventories and SBOMs against their respective outer files. It checked
573 text records per build, including repeated copies, for excluded paths,
local home markers and Gitleaks matches. It checked tar ownership fields
and rejected links. Dependency wheels were compared as whole files, not
recursively searched for secrets.

Seven initial Gitleaks matches traced to two generated inventory lines.
The values matched the SHA-256 digests of the license-expression 30.4.4
`license_key_index.json.ABOUT` and Windows multidict 7.2.1
`_testcapi.cp312-win_amd64.pyd` members in the locked wheels. Only the
exact line hashes in inventory files are excepted from the secret scan.
No other matches remained. This does not rule out unrecognized secrets,
other private information, or sensitive data in a future release.

[Regression controls](../tests/test_private_review.py) cover a clean
synthetic build, wrong manifest digest, private and escaping paths,
owner metadata, synthetic token, substituted wheel, divergent inventory
and incorrect inner manifest. Both candidates remain unsigned and private.

## Dev32 packaging

22 December 2026 · Unsigned test builds only. The host adapter now checks
private lock identity. Source and wheel contents passed
their allowlists, six XML SBOMs validated and all 214 manifest entries
matched. The [native advisory review](#openssl-advisory-comparison)
remains open. No scanner dependency changed.

| Artifact | SHA-256 |
|---|---|
| Source distribution | `fc1a06a181b96357cad87c4776ea29d7a6a301c5026d30f6f85621d0c2dfb9f7` |
| Wheel | `135f58e33f2ab34ef6a3c3079a288a52927b807907f01b6aee98126d08f2d812` |
| Setup script (checkout) | `a12030fb92e28424c4a35fc2c01caf88b1f41317626e73e391c44cd390845b81` |
| macOS ARM64 experimental archive | `3bc06267da39fbeea1fca95b1e16c5be6f4f31919a552cbb4b1e983c8c7bb0cd` |
| Linux ARM64 experimental archive | `46b83991b947461fe779949bb34216e74519c9ccf68c7948ba59b5366307ef38` |
| Review SHA256SUMS | `aa8f56ce67fd17617290c8dae9a53977142e49a9841c982b1d6a321ff386f66b` |

## Dev33 packaging

22 December 2026 · Unsigned test builds only. The worker now counts
header candidates once across chunk boundaries. Source and wheel contents passed
their allowlists, six XML SBOMs validated and all 214 manifest entries
matched. The [native advisory review](#openssl-advisory-comparison)
remains open. No scanner dependency changed.

| Artifact | SHA-256 |
|---|---|
| Source distribution | `be24ad929a095f684db86eaffe9ebeb1370744f709f280b68ee0a37ac08fe7f2` |
| Wheel | `35a288fc03050874df51bd409fe1994cb538c7401d0f02407db570dc023d857d` |
| Setup script (checkout) | `94a9e03663b90ab4c674e21d1fff6fec89852327087a3012851bbfed7a892b24` |
| macOS ARM64 experimental archive | `b92a41cf596575332ed385c7cead029aff15263c90fa22bbc3bbdca67c51a529` |
| Linux ARM64 experimental archive | `c9e51fec3c4655e2e7401e57c7be6a1609a1f26326093c5fedee1af0a4d3e463` |
| Review SHA256SUMS | `dbe21c5e111f1da0143daed8c67fafb5c178e494cd2c090429d3e14a50e79499` |

### Dev33 publication checks across platforms

22 December 2026 · Compared publication records with the [dev33
inventories](#dev33-packaging) for all 24 platform-specific runtime wheels
in each lock, plus the same two portable scanner wheels (GGUF Radar and
Promptfoo ModelAudit). This is a publisher check on a Mac. It neither runs
foreign binaries nor qualifies a platform. It leaves out other portable
dependencies and build tools.

| Wheel set and evidence | Exact signed name and SHA-256 | Verified SHA-256, tag order differs | No PyPI record | Unsupported publisher |
|---|---:|---:|---:|---:|
| [Mac ARM64](../results/mac-publishers-dev19.json) | 19 | 0 | 6 | 1 |
| [Linux ARM64](../results/linux-arm64-publishers-dev33.json) | 18 | 1 | 6 | 1 |
| [Linux x86-64 candidate](../results/linux-x86_64-publishers-dev33.json) | 18 | 1 | 6 | 1 |
| [Windows x86-64 candidate](../results/windows-x86_64-publishers-dev33.json) | 19 | 0 | 6 | 1 |

All 104 rows matched the inventory filenames and hashes. Counting shared
wheels once gives **98 distinct files**: 68 exact matches, two with the
same verified digest but a different filename, and 28 without verified
publication. The previous Mac results reproduced byte for byte. On each
target, cffi, grpcio, protobuf, pydantic-core, PyYAML and Safetensors had
no provenance record for the reviewed file. The google-crc32c record uses
Google rather than the reviewed GitHub workflow identity. Those results
are gaps in evidence, not tampering findings.

**Linux YARA.** The signed subjects for yara-python 4.5.4 list the same
two [platform tags](https://peps.python.org/pep-0425/#compressed-tag-sets)
in reverse order from each locked filename. The verifier retains both
names, checks the exact reviewed order for each architecture, compares
[parsed wheel identities](https://packaging.pypa.io/en/stable/utils.html#packaging.utils.parse_wheel_filename)
and verifies each signed digest against its own wheel. No other rename is
accepted. Neither a publication signature nor a matching filename resolves
the [native OpenSSL review](#openssl-advisory-comparison).

**Reproduce on macOS.** Follow the [offline verifier instructions](#dev18-mac-publisher-verification)
with the same reviewed tool and root. Collect the [PyPI Integrity API](https://docs.pypi.org/api/integrity/)
responses separately for each target's exact filenames. Save HTTP 200
bodies as PROJECT.json and the six HTTP 404 bodies as PROJECT.json.response,
using canonical package names. A saved error body documents the dated
observation, not a signed denial or a check of present availability.
Recheck changed evidence rather than relabelling it.

    python3.12 -IB tests/publisher_cli.py --target linux-arm64 \
      --gh /absolute/path/to/gh --gh-sha256 GH_DIGEST \
      --root ROOT.jsonl --root-sha256 ROOT_DIGEST \
      --wheels TARGET_WHEELS --portable-wheels SHARED_WHEELS \
      --provenance TARGET_RESPONSES

Other targets: `macos-arm64`, `linux-x86_64`, `windows-x86_64`.
Omit `--portable-wheels` if both shared wheels are in TARGET_WHEELS.
The original six-wheel command and Mac `--native` mode remain available.
Each expanded run checked 19 publications twice, with 19 wrong workflow
identities and 19 altered signatures rejected between those checks.
All 31 release tests passed, including rejection of changed tags, wrong
architectures, mismatched error bodies and conflicting evidence.

### PickleScan Rust source notices

The [dev33 inventory](../results/picklescan-notices-dev33.json) covers the four
pinned modelaudit-picklescan 0.2.0 wheels. Each wheel and its native extension
matched the corresponding release inventory by SHA-256. The review read the
extensions as bytes, without loading them.

The [companion lock](https://github.com/promptfoo/modelaudit/blob/aaad67c694abd203dc678f7b84212634da48d345/packages/modelaudit-picklescan/Cargo.lock)
references 14 external crates. Three of those names and versions appear in
path strings in all four extensions. Five more distinct crate versions in
the binaries match the [Rust library lock](https://github.com/rust-lang/rust/blob/20ddd01716a87c0fcf06ae4752d85a4abc15bcdf/library/Cargo.lock)
at the compiler revision found in all four. A path string can survive a build
without proving linkage. Its absence cannot rule out a dependency either.

To reproduce the offline check, place the companion Cargo.toml and Cargo.lock,
the Rust library lock as rust-Cargo.lock, Rust src/version as rust-version,
both root Rust licenses prefixed with rust-, and the 19 crate archives in
INPUTS. Use the revisions, source URLs and hashes in the inventory.

```sh
python -IB scripts/picklescan_notices.py INPUTS MAC_ARM LINUX_ARM LINUX_X64 WINDOWS_X64 --notices NEW_PRIVATE_DIR
```

The last four positional arguments are wheel directories. Two offline runs
produced identical inventories and notice bytes. The 42 crate notice files
and two Rust licenses yielded 17 distinct texts by SHA-256. The inventory
records declared licenses and evidence hashes, not the texts. Exact linked
components, applicable notice obligations and redistribution rights still
require review. This evidence does not clear binary distribution.

### PickleScan Rust advisory check

On 22 December 2026, two offline runs of cargo-audit 0.22.2 against the
[same 1,683-advisory RustSec snapshot](https://github.com/RustSec/advisory-db/tree/e333f6553aec20a43f15246f83b2054bc0b64ca2)
returned no matches or warnings for the companion lock (15 entries) or the
Rust library reference lock (50 entries). Those are separate graphs, not
65 confirmed binary dependencies. A single-package synthetic PyO3 0.28.0
lock triggered three advisories and exit 1; 0.29.0 triggered none and exit 0.
Neither control required installing PyO3. See the [inputs and results](../results/picklescan-advisories-dev33.json).

Run this in a clean review directory for each lock, with DB pointing to
a clean checkout at the recorded revision:

```sh
cargo-audit audit --db DB --no-fetch --no-yanked --json -f Cargo.lock
```

The offline run skips registry withdrawal checks. Separately, all 19 source
archives matched the checksums in the [crates.io index](https://doc.rust-lang.org/cargo/reference/registry-index.html);
none of those versions was marked as withdrawn. To repeat that check, add
`--index DIRECTORY` to the notice command above. Save each listed index URL
as a file named after the crate. Compare each returned registry record,
including its yanked flag, with the snapshot. Entry hashes exclude line endings.
A reported withdrawal requires review even if the command succeeds.
These checks do not assess unknown vulnerabilities or establish binary contents.

## Dev34 packaging

**22 December 2026 · Historical test archives after the lexer notice review.**
The wheel, source archive, setup script and runtime pins are unchanged.
These are unsigned local tests, not approved downloads.

| Artifact | SHA-256 |
|---|---|
| macOS ARM64 experimental archive | `7c4b4d762ad8c4c0f13202a609dce915d66e974305401e9647ffb1d335d9a587` |
| Linux ARM64 experimental archive | `c82d5d186788f0fd85decced0f254ceffc9c0e2692950e1a1dfaa85cd578571a` |
| Review SHA256SUMS | `84f48b974480fef4a17b5deba7c64a4bb4ed6df5cbdfea2cf4747997809efd53` |

### Mac candidate source coverage

The [source inventory](../results/mac-yara-source-scope-dev34.tsv) separates
files in the signed source archive from files listed as compiler dependencies
for the [optimized Mac trial](#mac-yara-scanner-comparison). The binding
and 108 of 129 libyara files appear in the dependency replay. Both lexer
headers appear. Their first 28 lines match the [preserved original notice](../LICENSES/YARA-Lexer.txt)
byte for byte. This credit is separate from the grouped YARA Authors
notice. It is now bound to the reviewed Mac and Linux extensions in the
inventory and SBOM and included in both offline test archives.

For this check, all unpacked source inputs matched the verified source
archive. Each of the 55 compile inputs had a corresponding object in
the link command. Clang `-MM` replayed the same macros, include paths,
target, optimization and language flags inside the restricted build
environment. The final column counts translation units that name a file
directly or through includes. Zero means absent from this replay. These
are dependencies of the local trial, not proof of retained machine code,
the build inputs of the PyPI binaries or the licensing of system headers.

Of 11 files without a matched license header, five were absent: `dex.h`
and four protocol test files. The other six trace to these YARA changes:

| Inputs | Earliest path history examined |
|---|---|
| dotnet.h and pe_utils.h | [CLI parsing support](https://github.com/VirusTotal/yara/commit/7f1596d5b802567a0b81d95ddd0f6b3ebb234d6a) |
| elf_utils.h and simple_str.h | [ELF changes](https://github.com/VirusTotal/yara/commit/19ac2efeb89b88f938fd64234791149ec7edf00f), not among the six files copied from the TLSH C port |
| notebook.h | [Notebook implementation](https://github.com/VirusTotal/yara/commit/e7b18016fbb79f3eb8dced5ad7b6d4cc5975160b) |
| modules/module_list | [Module support](https://github.com/VirusTotal/yara/commit/a89001261f20c0ae90d9fea73a017c0f76db1a3b), then [path rename](https://github.com/VirusTotal/yara/commit/86b09b48b40c564b47facb3c12c89cdeb5330e6e) |

The [project notice](../LICENSES/YARA-COPYING.txt) travels with the
application. Path history identifies the source of the six files, not
an independent grant of redistribution rights. In particular, do not
infer a header’s terms from the neighboring implementation alone.

All 37 release tests passed, including denial of altered lexer notices.
Six XML SBOMs validated, 221 outer checksums matched and 592 text
records passed privacy review (dependency wheels checked by lock).
The offline tests passed on Apple Silicon and local Debian ARM64 with
235 and 232 checksums respectively. Both verified all 90 wheels, the
notice files and matching SBOM properties, both CLI diagnostics, template
cases, reuse and removal. Linux observed both grandchild controls and no
covered outbound attempts. Mac process-tree coverage is still incomplete.
The native advisory result remains unchanged (exit 20).

### Earlier dev34 engine build · hashes superseded

| Artifact | SHA-256 |
|---|---|
| macOS ARM64 experimental archive | `60f956f977ccb5ee7d0e2dd0403356890d1307054787121cb561ccc6b7a27c08` |
| Linux ARM64 experimental archive | `a574d7fb78ef876de7faffba78f258975a07b48eecddc2f09c994990249e486b` |
| Review SHA256SUMS | `e0896ed72f03f9093df671055107f9cb4897eb9199a2463715e3a1aed95b2091` |

### YARA engine credits and TLSH

Removing the direct OpenSSL dependency does not remove all embedded
third-party code. The locked Mac and Linux extensions and the optimized
local Mac candidate all define `tlsh_new`, `tlsh_update`, `tlsh_final` and
`dotnet__declarations` (LLVM 23.1.8, `llvm-nm --defined-only`). Symbol
names alone cannot identify the exact source or show runtime use. The
Windows candidate remains unverified.

[YARA’s integration record](https://github.com/VirusTotal/yara/pull/1624)
identifies [Avast’s C port](https://github.com/avast/tlshc/tree/c8dc45d4d61b0c1f2913e992afa819d7e8594e66)
of Trend Micro TLSH. The five files under `src/` and the public header
have identical Git blob IDs in that port and [YARA’s initial import](https://github.com/VirusTotal/yara/commit/19ac2efeb89b88f938fd64234791149ec7edf00f).
In the [engine revision bound to the reviewed source](https://github.com/VirusTotal/yara/tree/7ff39042be5c63682a037e13a75221d59393cf8b/libyara/tlshc)
only the public header remains byte-identical. The preserved
[TLSH license](../LICENSES/YARA-TLSH-C.txt) includes the complete
[Trend Micro notice](https://github.com/avast/tlshc/blob/c8dc45d4d61b0c1f2913e992afa819d7e8594e66/NOTICE.txt).
It offers Apache-2.0 **or** BSD-3-Clause for that component, not for the
entire wheel.

The 129 libyara files in the signed source archive break down as follows.
Counts describe source files, not linked objects.

| Files | Evidence and remaining scope |
|---:|---|
| 93 | [YARA Authors notices](../LICENSES/YARA-Authors.txt) grouped by 21 original credits. Shared terms matched COPYING after whitespace normalization. |
| 2 | [hex_lexer.h](https://github.com/VirusTotal/yara/blob/7ff39042be5c63682a037e13a75221d59393cf8b/libyara/include/yara/hex_lexer.h) and [lexer.h](https://github.com/VirusTotal/yara/blob/7ff39042be5c63682a037e13a75221d59393cf8b/libyara/include/yara/lexer.h) carry a separate Victor M. Alvarez credit. The [separate original notice](../LICENSES/YARA-Lexer.txt) is included in the revised archives. |
| 10 | [Avast Authenticode parser](#authenticode-parser-in-yara), MIT. Excluded from the local no-OpenSSL candidate. |
| 6 | TLSH C port described above. |
| 6 | Generated grammar sources and headers include the [Bison exception](https://github.com/VirusTotal/yara/blob/7ff39042be5c63682a037e13a75221d59393cf8b/libyara/grammar.c#L21-L32). Check applicability to the distributed work, not the generator alone. |
| 1 | [dotnet.c header](../LICENSES/YARA-dotnet.txt), Apache-2.0. |
| 11 | Six headers, the module list and four generated protocol files had no matched license header. Absence of a header is not a permission grant. |

Three lexer sources in the first row identify Flex 2.6.4. The
[generator notice](https://github.com/westes/flex/blob/v2.6.4/COPYING)
distinguishes generated scanner output from Flex itself. The YARA credits
in those files remain relevant.

The inventory and CycloneDX component properties now carry the three
additional notice digests, source URLs and separate terms for each
reviewed extension. The [release tests](../tests/test_release.py) reject
changed notices. All 37 passed; six XML SBOMs validated, 220 outer
checksums matched and 589 text records passed the artifact review.
Dependency wheels were checked by lock in that privacy review. The
OpenSSL comparison still returned 20 and the report did not change.
Redistribution remains on hold.

Both revised ARM64 archives passed the [offline tests](../tests/offline_cli.py):
234 checksums on Mac and 231 on Debian, 90 wheels each. Both rejected
missing, altered and external wheels. The installer, both CLI diagnostics,
the inert template cases, reuse and removal passed. The Linux observer
detected both grandchild controls and no covered outbound attempts during
setup. The Mac whole-process-tree observation gap remains open.

### Earlier dev34 Authenticode build · hashes superseded

| Artifact | SHA-256 |
|---|---|
| macOS ARM64 experimental archive | `7875585aa7c2b7f37a0364a12ba270a9b02861630dee577479dda65315f6db02` |
| Linux ARM64 experimental archive | `36cf0fb5eee4a6bfb7132472adb01f529fac5b134fdb85606020cc5eef77e0b9` |
| Review SHA256SUMS | `af202a74a662d07ab4a15d04674cf61e4c27c8a56b35bcaa66ce70f997807aa1` |

### Authenticode parser in YARA

The locked YARA extension contains more than the Python binding and the
engine. Ten files in the [verified source archive](#mac-yara-source-experiment)
share the same [Avast Software permission notice](../LICENSES/YARA-Avast-Authenticode.txt).
The first 20 lines match the [upstream header](https://github.com/VirusTotal/yara/blob/7ff39042be5c63682a037e13a75221d59393cf8b/libyara/modules/pe/authenticode-parser/structs.h#L1-L20)
byte for byte. All 129 files under `yara/libyara` in that archive matched
the corresponding Git blob identifiers in the pinned engine tree.

LLVM 23.1.8 `llvm-nm --defined-only` found `initialize_authenticode_parser`,
`authenticode_array_free` and `authenticode_new` as defined text symbols in
the macOS ARM64 and both Linux extensions. The Windows candidate exposed no
symbols to this check. Its parser status remains unknown. These results
do not establish the exact source revision linked into a binary or whether
an inspection invokes these functions.

The [release check](../scripts/release_evidence.py) binds the MIT notice to
the parser inside each of the three exact extension builds. It does not
apply that license to the whole extension or to libcrypto. The notice
digest, attribution and source appear on the extension in the inventory
and CycloneDX SBOM. Both ARM64 offline archives contain the unchanged
notice. Compared with the preceding archives, only that file, the
inventory, SBOM and checksums changed.

All 36 release tests passed. Six XML SBOMs validated, 217 outer checksums
matched and the artifact review checked 580 text records. Dependency wheels
were verified by lock only in the privacy check. The OpenSSL advisory
comparison still returned 20 with an unchanged report.

Both inner manifests matched every file (Mac 231, Linux 228). Two
disposable Apple Silicon installs verified 90 wheels, 141 installed notice
members and 159 native members each. The normal run passed both CLI
diagnostics, the inert QUICK and template cases, all 17 documented options,
full inspection, cache reuse and default removal. The second passed reset,
history retention across reinstall, refusal checks and explicit purge.
These tests did not trace every network operation.

On Debian ARM64, the revised offline archive passed the normal run in a
local container, including verification of 141 notice and 160 native
members. The observer saw the grandchild controls before and after the
installation and no covered outbound attempts during it. On both systems
the template cases returned PASS for the reference, BLOCK for the changed
template in targeted and full scans, then REVIEW without the reference.

### Earlier dev34 notice build · hashes superseded

| Artifact | SHA-256 |
|---|---|
| macOS ARM64 experimental archive | `5c0c28f5dbfac8a8cab350f0b2a68eaf9f0dcdcd7ee4696d04b00239c1fa8784` |
| Linux ARM64 experimental archive | `76655c823fa9d3b240e16f4933d75d113fbb0d1ebb60797786d155b5d68d19d8` |
| Review SHA256SUMS | `e11e9ab7f9659d34298c6fb03273c5120606aa6da4e1989a165126a678f05c9f` |

### Sun notices in the Mac SciPy runtime

The [GCC 13.4.0 source archive](https://ftp.gnu.org/gnu/gcc/gcc-13.4.0/gcc-13.4.0.tar.xz)
matched the source digest in the [bottle comparison](#mac-scipy-library-comparison).
The first Mac test bundle included the library license but omitted two
permission notices that require preservation. The revised archive includes
both, unchanged, with source references and digests on the libquadmath
component in the inventory and CycloneDX SBOM:

| Original source | Preserved notice | Files with that exact notice |
|---|---|---:|
| [acoshq.c](https://github.com/gcc-mirror/gcc/blob/99677969d463d75a562f94460ea75e9f6a016b4f/libquadmath/math/acoshq.c#L5-L14) | [Sun Microsystems, 1993](../LICENSES/GCC-13.4.0-libquadmath-Sun-1993.txt) | 35 |
| [fmodq.c](https://github.com/gcc-mirror/gcc/blob/99677969d463d75a562f94460ea75e9f6a016b4f/libquadmath/math/fmodq.c#L4-L13) | [Sun Microsystems, 1993 and 2011](../LICENSES/GCC-13.4.0-libquadmath-Sun-1993-2011.txt) | 1 |

The [source marker inventory](../results/mac-scipy-quadmath-dev34.json)
covers 114 C sources named in Makefile.am, one included C file and 12
headers. Of these 127 files, 89 contain a version 2.1 or later marker,
seven have a version 2 or later marker and one states public domain. Nine
of the 89 also have a Sun notice. Three files have none of the checked
markers: `math/nanq.c`, `math/sqrtq.c` and `strtod/tens_in_limb.c`.
Missing markers do not mean unrestricted use. The reviewed Darwin patch
touches four build files in this component, not those C or header files.

To repeat the [offline comparison](../tests/scipy_bottle.py), add
`--quadmath gcc-13.4.0.tar.xz gcc-13.4.0.diff` to the bottle command
above. The test verifies both input hashes and reads the sources as data.
It does not build the compiler, identify every linked object or determine
the license for the binary. Corresponding source, relinking and
redistribution review remain open.

All 35 release tests passed. Six XML SBOMs validated, all 216 outer
manifest entries matched and 577 text records passed the privacy check.
Dependency wheels were checked by lock. The OpenSSL advisory check still
returned 20. The Mac rehearsal checked 230 manifest entries and passed
the offline installation, template cases and removal.

The first Mac archive failed the new notice check before installation.
In the revised Mac archive, only the inventory, SBOM and manifest changed
besides the two added files. In the Linux ARM64 archive only the SBOM
and manifest changed. Its 227 checksums, offline installation, template
cases and removal passed. The Linux observer saw both grandchild controls
and no covered egress during setup. Neither test clears case 19 on Mac.

### First dev34 build · archive and manifest hashes superseded

22 December 2026 · Unsigned test builds only. The runtime and installer now
apply the same macOS and glibc version checks. Source and wheel contents passed
their allowlists, six XML SBOMs validated and all 214 manifest entries
matched. The [native advisory review](#openssl-advisory-comparison)
remains open. No scanner dependency changed.

| Artifact | SHA-256 |
|---|---|
| Source distribution | `1f50b0a0bc6700dff86f5e6d7e650d229312ab26c4dba7ef1a2eba34a008e12d` |
| Wheel | `97c0a0b896a44392858e6419b90e246921a3bd1cd1ebe8b0ea4f96a31d950fce` |
| Setup script (checkout) | `b12a77c1b06481b59587f119f479e9684cd9705ad0a73d91e2b9446af5612d69` |
| macOS ARM64 experimental archive | `f183966f8b51024a288480e1ad2191dc03da1e598e861e9d9f9601f740bfdc3e` |
| Linux ARM64 experimental archive | `79af2eebea141d17248b78aad70644373ebc77015c7278b3902e59f274d79962` |
| Review SHA256SUMS | `d78bc53a367503fb2b1123f6637a696c10f92b5295d5baa426ab5f8bab8d6b72` |

A second network-denied build in the same environment produced identical
wheel and source archive bytes. This does not establish cross-host
reproducibility. The artifact privacy check covered 214 manifest entries
and 573 text records; external dependency wheels were checked by lock.
The native advisory comparison returned 20 and reproduced the dev26
result byte for byte. No binary distribution clearance.

### Mac YARA source experiment

On 22 December 2026 two clean builds of the same upstream source on one
Apple Silicon machine produced byte-identical wheels without a direct
libcrypto dependency. **Review only.** Neither wheel is an approved
dependency. The published Mac lock, installer and installed scanner still
use the original wheel. Its [advisory findings](#openssl-advisory-comparison)
remain open.

**Origin.** The [PyPI source archive](https://pypi.org/project/yara-python/4.5.4/#files)
passed the same workflow identity, revision, signed subject, digest and
transparency checks as the [wheel review](#mac-yara-wheel-alternatives).
Verification failed with a different expected identity and with a changed
signature, then succeeded again on the original. To check the archive
without unpacking or building it, use the [publication check](../tests/publisher_cli.py)
with the reviewed gh and trust root described above, adding
`--yara-source`. Place `yara_python-4.5.4.tar.gz` in the directory supplied
to `--wheels` and the archive's own PyPI provenance in a separate
`--provenance` directory as `yara-python.json`. This checks the source
publication, not the locally built wheel.

**Build scope.** macOS 27.3, Homebrew CPython 3.12.16, Apple clang 21.0.0
(2100.5.3.3), SDK 27.3. The unmodified [upstream build script](https://github.com/VirusTotal/yara-python/blob/74920b6da9a70a162b3bdc41b30e4af02e5c7dff/setup.py#L282-L311)
matched the source archive byte for byte. The manual trial used
`bdist_wheel` with setuptools 84.2.1 installed from a hash-checked wheel,
a clean environment, network denied, writes limited to the scratch tree
and null device, and a read allowlist excluding external OpenSSL headers.
The Command Line Tools bin directory preceded system tools. Flags:
`CFLAGS=-g0`, `ARCHFLAGS=-arch arm64`, `MACOSX_DEPLOYMENT_TARGET=15.0`,
`SOURCE_DATE_EPOCH=1780000000`. An earlier trial without the compiler
probe path was discarded: even the standard boolean header check failed.
Both retained builds detected stdbool, memmem, strlcpy and strlcat.
The extension declares minimum macOS 15, but the wheel tag is **macOS 27**.
This does not establish a working install on macOS 15.

| Object | SHA-256 |
|---|---|
| PyPI source archive | `4c682170f3d5cb3a73aa1bd0dc9ab1c0957437b937b7a83ff6d7ffd366415b9c` |
| setuptools build wheel | `ca140b45d5325a9478f880e351484f62fef15f336462e449ca0c03c873d589c2` |
| Both local cp312 macosx_27_0_arm64 wheels | `edefc9d887cc9bd58c58a7579d100a247024023cc22d96cba157f76674d72ae3` |
| Local YARA extension | `b82649e73fac311ec10968f5a95a0e31b56f109864183f738a8442fba21244f3` |

**What changed.** The extension listed only libSystem in `otool -L`.
The build omitted the optional hash module and PE Authenticode parser.
The YARA module list lost only `hash`; PE remained listed. This is not
a drop-in replacement for arbitrary YARA users. MAVRIS computes its
artifact fingerprints separately. This trial says nothing about OpenSSL
in Python or other dependencies.

**Matched controls.** In separate temporary environments, the locked
wheel and the candidate both passed the [same sandboxed probe](../tests/test_yara_review.py)
using the dev34 scanner profile. Each returned the expected result for
all 13 inputs: four Radar positives, four near misses, one plain negative,
two literal-rule controls and two math module controls. Only the math
controls requested a module. These are marker tests, not evidence of
equivalence on all files. The full seven-test YARA review suite ran only
on the locked installation.

Before considering adoption, review native notices (the wheel carries
only the binding's license file), qualify the build chain and minimum OS,
and exercise the complete scanner, installer and upgrade suite against
a separately reviewed dependency lock. Do not build from source as an
installer fallback.

### Mac YARA scanner comparison

The optimized local build is the stronger candidate for further testing.
It removed YARA’s direct libcrypto dependency and matched the locked
scanner’s decisions on the tested fixtures. The unoptimized build took
more than twice as long to check the same input. **Neither build is
approved for installation or redistribution.** The standard installation
still uses the published YARA wheel.

22 December 2026 · Apple Silicon, macOS 27.3, CPython 3.12.16,
yara-python 4.5.4. [Measurements, digests and run order](../results/mac-yara-prefix-dev34.json)
for the [prefix test](../tests/comparison/yara_prefix.py). Times are
medians across six fresh workers per build. Memory is the highest worker
RSS observed, including test data, not the memory used by YARA alone.

| Mac wheel | Compile | Negative 16 MiB | Positive 16 MiB | Peak worker |
|---|---:|---:|---:|---:|
| A · Locked PyPI | 0.65 ms | 29.27 ms | 29.25 ms | 75.78 MiB |
| B · Local, no optimization flag | 1.06 ms | 63.32 ms | 63.30 ms | 73.66 MiB |
| C · Local, optimized | 0.64 ms | 28.09 ms | 28.00 ms | 73.62 MiB |

Each worker compiled the four pinned Radar rules once and checked two
in-memory samples with the same deterministic body. The negative sample
ended in spaces; the positive ended in two inert template markers.
Each build returned the expected single rule on 6/6 positives and no
hits on 6/6 negatives. These are repeat measurements of one pair, not
12 independent detection cases. Timing excludes worker startup, sample
generation, disk reads, fingerprinting and the other scanners. The small
difference between A and C does not establish a faster full audit.

To repeat with independently reviewed installations, use each environment’s
Python to run `python -IB tests/comparison/yara_prefix.py`. Use the orders
ABC, CBA, BCA, ACB, CAB and BAC, adding `--positive-first` on even rounds
(counting from one). Compare the reported extension and lock hashes with
the expected inputs. A version match alone cannot identify the binary.

**Candidate scope.** The [source experiment](#mac-yara-source-experiment)
used the same build tools and isolated source inputs. B and C specified
`bdist_wheel --plat-name macosx-15.0-arm64` alongside the deployment target.
B used `-g0`; C used `-O2 -g0 -fstack-protector-strong`. Two clean builds
of each variant produced identical wheel bytes within the pair. B’s
extension matched the earlier macOS 27-tagged trial byte for byte.
LLVM showed a macOS 15 minimum and only libSystem as a direct library
dependency for B and C. Neither was run on macOS 15. Both omit the optional
hash module and Authenticode parser. Both logged eight discarded-qualifier
warnings, two typedef redefinitions and a pointer/integer comparison.

The local builds used isolated copies of revision `64b86a3` with a
candidate-specific wheel hash, local source label, matching lock digest
and distinct application version suffix. No production pin changed.
Installation used only local wheels with required hashes and no index.
Both environments passed `pip check`, the installed CLI and pack exercises,
and 33 signature tests each. Each produced the same 29 normalized
[wheel cases](../tests/wheel_cli.py) as the locked build (SHA-256
`79b344e62553f970f463446817053965e231ec550bacfe433d1303bc0831a0f8`).

Both candidate source checkouts passed 171/171 shared tests and 31/31
applicable evidence tests in their respective environments. Each skipped
one Linux-only libseccomp test. All four candidate wheels (two MAVRIS and
two YARA) passed the layout and RECORD checks. These are isolated wheel
and source tests, not installer, upgrade or minimum-OS qualification.
A separate [offline upgrade test](experimental-setup.md#same-version-yara-replacement-on-apple-silicon) exercised the candidate with a disposable installer.
The local source label is not an approved download URL. Distribution
still requires a reviewed build and delivery path, native license review,
and verification of installation, repair and rollback.


## Dev39 packaging

The [preflight revision](#dev39-preflight-revision) supersedes the
archive, setup and manifest hashes below. The wheel and source
distribution remain unchanged.

**22 December 2026 · Unsigned test builds only.** Compare an authorized
test archive against a separately trusted copy of this record before
extraction. The table identifies the builds. It does not authenticate
the publisher or grant redistribution approval.

| Artifact | SHA-256 |
|---|---|
| macOS ARM64 experimental archive | `dd7d75910b5fda317fc6c485b18f7a16222edde63cd66ddd201cc49d298aac57` |
| Linux ARM64 experimental archive | `09f4d3ca80c7f62c92a4f0c67ed648127e17871565d7b66a3fb739b780d1d0ea` |
| Wheel | `eba26e94583516c0f431298dff624ab795e5f39102d05f01b7fa1356e3a9e380` |
| Source distribution | `8fd9d1c212dc8f5cbbc6a3111c2d190a02e0540cc175afbc2c320d2f1eea2433` |
| Checkout setup script | `14dc685df873b7f77c25292b7ec495aaa9d89fd8fb90370f60096526d48c48fa` |
| Review SHA256SUMS | `132348aac2dc6fb12947dcc1f1223952fb1ab90098c9fb4b120f9ffd936df5c1` |

The [discovery correction](platform-support.md#dev39-loader-discovery)
keeps the previous dependency locks. All 221 manifest entries verified.
The privacy check covered 593 text records; dependency wheels were
checked against their locks only. The 22 December PyPI snapshot found
zero matches and no unresolved versions across 97 releases. The
[native version matches](#openssl-advisory-comparison) remain unchanged.
These results do not authorize redistribution.

## Dev38 packaging

**22 December 2026 · Unsigned test builds only.** Compare an authorized
test archive against a separately trusted copy of this record before
extraction. The table identifies the builds. It does not authenticate
the publisher or grant redistribution approval.

| Artifact | SHA-256 |
|---|---|
| macOS ARM64 experimental archive | `0f11ed20d339f1edae28d24e1357ef3f502b74f9c50b9baee95cad5d8372e28c` |
| Linux ARM64 experimental archive | `076d4e27609665cc2f12925ff05bd12dcd9eb68b0009c63ec718486337625712` |
| Wheel | `1374f8e429c0f500bfd016db26800440c627dbb782abe680b1d2241a5d9e4abf` |
| Source distribution | `e0649375db728a822555830c057b5949798eaa704ef3836ff851e34ac65f28ac` |
| Checkout setup script | `7a09593a07dc83eee4923ab654d88cdaed42816e977e58b2ba28ec0723cd01f6` |
| Review SHA256SUMS | `f90a33f9c49fe76a9337f38020438ae187ba480fcdf3075831039eb9944bdb66` |

The [metadata correction](platform-support.md#dev38-metadata-inspection)
changes the worker, not the dependency locks. All 221 manifest entries
verified. The privacy check covered 593 text records; dependency wheels
were checked against their locks, not inspected for private strings.
The 22 December PyPI snapshot returned no matches or unresolved versions
across 97 releases. The [native comparison](#openssl-advisory-comparison)
still returned the same version matches. Neither test clears redistribution.

## Dev37 packaging

**22 December 2026 · Unsigned test builds only.** Compare an authorized
test archive against a separately trusted copy of this record before
extraction. The table identifies the builds. It does not authenticate
the publisher or grant redistribution approval.

| Artifact | SHA-256 |
|---|---|
| macOS ARM64 experimental archive | `2e04334e76b649276b29bc231798b31adf6ef1d13480f2469be3ec9a207623c6` |
| Linux ARM64 experimental archive | `d806ea64dd7702a3d42550e553abce0f71a767ef9d71e958fdd23db7f23ea884` |
| Wheel | `a83876dd38900f612380694a5622b60244b2f5fbe03847cd7aa51592012425e2` |
| Source distribution | `357cbc2ce4414a26ec8df6e6d7a6b8d5cbcd2c64d80505835d2415d46a1101d9` |
| Checkout setup script | `271f1ad4124206c78d9fd7e290c4ceac87fa044eb25ca5e6514b5c296944ada4` |
| Review SHA256SUMS | `9e6f95c5825b2a9c203b90aa1d309b3ec81e95b13e608fa1a476c99a507e89a3` |

The [Quick window correction](platform-support.md#dev37-quick-windows)
changed the application, not the scanner dependencies. All 221 manifest
entries matched. The review checked 593 text records and verified
dependency wheels against their locks. The 22 December PyPI advisory
snapshot returned no matches or unresolved versions across 97 releases.
The [native advisory comparison](#openssl-advisory-comparison) still
returned 20 (matches found) with the same results as dev35.

## Dev36 packaging

**22 December 2026 · Unsigned test builds only.** Compare an authorized
test archive against a separately trusted copy of this record before
extraction. The table identifies the builds. It does not authenticate
the publisher or grant redistribution approval.

| Artifact | SHA-256 |
|---|---|
| macOS ARM64 experimental archive | `4b6131b423920947532d1975266db1ba80def3a4abcd5aa57a2d819a1cbdce09` |
| Linux ARM64 experimental archive | `75338b4b50a17272a00d5b8687e66c96d8060a1787a74c09fcfec9771f853702` |
| Wheel | `9b8715871dcf237f776243c2bf27efa701ede9bb8faf491833f3e489183055b6` |
| Source distribution | `bbb41e1bb80c69a9c914cf5681fe0f0de7985276d2edeb602c68d7acd09f1c0e` |
| Checkout setup script | `2260a2a363a64353ce4b5d348faf79f584eadb27e5c3ee33877d2b6da8c12e1f` |
| Review SHA256SUMS | `f0b7aa2367fe38ca42b42265d92840a3eecd7a400dce762b5b6f7ec429d7d897` |

The [state preflight](experimental-setup.md#retained-state-preflight)
changed the setup script and both archives, not the application wheel or
source distribution. All 221 manifest entries matched. The review checked
593 text records and verified dependency wheels against their locks.
The same PyPI snapshot found zero matches and no unresolved versions
across 97 releases. The native advisory results below were unchanged.

### Initial dev36 packaging · hashes superseded

| Artifact | SHA-256 |
|---|---|
| macOS ARM64 experimental archive | `2e533c439d06c90f45afbae3763058a17f32b9e89326cabbbcb386aaf682549a` |
| Linux ARM64 experimental archive | `a6708baf409fc00ae45234a70c8eac18a6fd2ea115495abf91952b66e6b31747` |
| Wheel | `9b8715871dcf237f776243c2bf27efa701ede9bb8faf491833f3e489183055b6` |
| Source distribution | `bbb41e1bb80c69a9c914cf5681fe0f0de7985276d2edeb602c68d7acd09f1c0e` |
| Checkout setup script | `f74e297a10d466a952b833010f910ff6e857883a893309d9cade1224176d0939` |
| Review SHA256SUMS | `bdce7aae5e7a51e1e142f6587b4508146e2fb11a6fecfd9927429b14a02d3c15` |

All 221 manifest entries matched. The local review checked 593 text
records. It verified dependency wheels against their locks, not by
reviewing their code. The 22 December PyPI advisory snapshot returned
zero matches and no unresolved versions across 97 releases. The separate
[native library comparison](#openssl-advisory-comparison) reproduced the
dev35 results byte for byte, including the outstanding OpenSSL matches.
The [Mac registry fix](experimental-setup.md#dev36-mac-state-selection)
does not address those advisories.

## Dev35 packaging

**22 December 2026 · Unsigned test builds only.** Compare an authorized
test archive against a separately trusted copy of this record before
extraction. The table identifies the builds. It does not authenticate
the publisher or grant redistribution approval.

| Artifact | SHA-256 |
|---|---|
| macOS ARM64 experimental archive | `f164e7f0ba368e0041bcf783636660235d492a6abb849cd9c501d96d91e9434f` |
| Linux ARM64 experimental archive | `57d95ab0f5edae12c61543afe6b0f53644d6001d1ea36b0a063cd8c80de249d9` |
| Wheel | `01006d47d9f1437cf5b2822de4fd819e079f58fbc4e6470102f64da89d0fff8b` |
| Source distribution | `05b2695294d720bb8a3b0f0f8e0534162d7a07dd0269ad61da46955c85489b87` |
| Checkout setup script | `7d41a4664284b10c67826c9fe374548357bbc663b911d64e28d4d51fd0682bd3` |
| Review SHA256SUMS | `6c34c5188381b6a8097ea5cbc321b0e07b791400e5d7fe2d94731622379df878` |

The [checkout preflight](experimental-setup.md#offline-preflight-results)
changed the setup script shared with both offline bundles. Application
and dependency wheels are unchanged.

### Dev35 Rust reference build · hashes superseded

| Artifact | SHA-256 |
|---|---|
| macOS ARM64 experimental archive | `fed02d5040becab39846ca6602ee42a425bdf5f41702ec1368f0e7da4e80debb` |
| Linux ARM64 experimental archive | `445d441d4956a06a92db9234e11c2191cdcc6079090d43b2a82d0cac11c3f59c` |
| Wheel | `01006d47d9f1437cf5b2822de4fd819e079f58fbc4e6470102f64da89d0fff8b` |
| Source distribution | `05b2695294d720bb8a3b0f0f8e0534162d7a07dd0269ad61da46955c85489b87` |
| Checkout setup script | `da1bc3096415f6d1cb47f1b84f6799fbf471794a2131287768bd087c4e665cdc` |
| Review SHA256SUMS | `b163b888ddbcfa37b63c60b66d6c3c8104d562e794963f5b2ec63feb22fac5f9` |

Only the inventory, CycloneDX JSON and inner checksum manifest changed
inside each archive to include [PickleScan source references](#rust-references-in-the-release-sbom).
The installer, application, dependency wheels and notice texts are unchanged.

### Dev35 installed notices build · hashes superseded

| Artifact | SHA-256 |
|---|---|
| macOS ARM64 experimental archive | `1d99197565720a7685c2911b807cd6409e666f1bbe714c5ff87921080752ce96` |
| Linux ARM64 experimental archive | `2018bb2155dada60e2ed0174498d960fb9908443757cf9b1902a8d36f22ae0d5` |
| Wheel | `01006d47d9f1437cf5b2822de4fd819e079f58fbc4e6470102f64da89d0fff8b` |
| Source distribution | `05b2695294d720bb8a3b0f0f8e0534162d7a07dd0269ad61da46955c85489b87` |
| Checkout setup script | `da1bc3096415f6d1cb47f1b84f6799fbf471794a2131287768bd087c4e665cdc` |
| Review SHA256SUMS | `069dad90eae691c9d29ec3888816f8ac1258386a990d6e525325b91d23d5afd3` |

The [installer](experimental-setup.md#installed-native-notices) now
retains separate notices for native components. The application wheel
and dependency locks did not change. The previous archives remain
historical evidence, not interchangeable installation inputs.

### Dev35 local staging build · hashes superseded

| Artifact | SHA-256 |
|---|---|
| macOS ARM64 experimental archive | `5fd0387a5171295e3df64262d21b63cdd535454bbba18538ed766561a0a20912` |
| Linux ARM64 experimental archive | `af360ac124be692ad0f207a5c1e21f10885f5c1ae1119946ed9f1f543c9efcf4` |
| Wheel | `01006d47d9f1437cf5b2822de4fd819e079f58fbc4e6470102f64da89d0fff8b` |
| Source distribution | `05b2695294d720bb8a3b0f0f8e0534162d7a07dd0269ad61da46955c85489b87` |
| Checkout setup script | `54730411814d3462fceb99c4f610321af46a45f11609af369b60ebf222f3e560` |
| Review SHA256SUMS | `2b8bcd9d7eeecabcd7e2d20ddd68d123d7d36770fa0a8853d6ff14bda3cc8efd` |

The [bounded staging checks](experimental-setup.md#local-installer-inputs)
changed the installer, not the application wheel or dependency locks.
All 221 checksums matched. The private-content check covered 593 text
records and checked dependency wheels by lock only.

### Dev35 removal build · hashes superseded

| Artifact | SHA-256 |
|---|---|
| macOS ARM64 experimental archive | `96d68b29d3176ec9f6f6e153f0289a774fb94eb4c0cc38a3fbacd05b9e006199` |
| Linux ARM64 experimental archive | `60a7df3b887e622368095b97e9c8427bda8935d41410c3ad54cbc8c28a9a426d` |
| Wheel | `01006d47d9f1437cf5b2822de4fd819e079f58fbc4e6470102f64da89d0fff8b` |
| Source distribution | `05b2695294d720bb8a3b0f0f8e0534162d7a07dd0269ad61da46955c85489b87` |
| Checkout setup script | `a128c6adc0e97c4283fa040f43be4c400963a932f359bf8c2be32f588304bc0e` |
| Review SHA256SUMS | `e4cb14cc6db3df847d32d5f8e033cd091a162be81fcfe6543659623225d78b25` |

The [removal checks](experimental-setup.md#dev35-removal-checks) changed
the installer, SBOM and manifest inside each ARM64 archive. Application
and dependency wheels are unchanged. All 221 review checksums matched;
593 text records passed the private-content check. Dependency wheels
were checked by lock only.

### Dev35 lock snapshot build · hashes superseded

| Artifact | SHA-256 |
|---|---|
| macOS ARM64 experimental archive | `e177aeec3c1815ab0107c345fc8af694194c5aeb7960c6d6cff4e229d1b52492` |
| Linux ARM64 experimental archive | `1f6ff7b334408c743b33d6ae13e6e328e4feb0c291494dfa5b62db452430c87e` |
| Wheel | `01006d47d9f1437cf5b2822de4fd819e079f58fbc4e6470102f64da89d0fff8b` |
| Source distribution | `05b2695294d720bb8a3b0f0f8e0534162d7a07dd0269ad61da46955c85489b87` |
| Checkout setup script | `164e31eae5b34a8f8464b9c09787fabc8aeeba4c6d6942dcc65a8676e9e28857` |
| Review SHA256SUMS | `867622b98e33cdaed6f09d77ead182b83b4c4e22980d77e7fd3363a41843892a` |

The [lock snapshot change](experimental-setup.md#dev35-dependency-lock-snapshots)
applies to both online and offline installation. Only the installer,
SBOM and manifest changed inside each ARM64 archive. All 221 review
entries matched. The private-content check covered 593 text records,
with dependency wheels checked against locks only.

### Dev35 connection reuse build · hashes superseded

| Artifact | SHA-256 |
|---|---|
| macOS ARM64 experimental archive | `2cd7bfb7287b1926c8446bf3717bdd7ea283175bc2d4cb15642a81b9958627cd` |
| Linux ARM64 experimental archive | `bd9417bab1efbc68b127419d2413d82657c05b6adc3604f70e0195f866c950cc` |
| Wheel | `01006d47d9f1437cf5b2822de4fd819e079f58fbc4e6470102f64da89d0fff8b` |
| Source distribution | `05b2695294d720bb8a3b0f0f8e0534162d7a07dd0269ad61da46955c85489b87` |
| Checkout setup script | `700fc12eb6702d9931548307c3b5f33e51df877a2c4e5e19a3cc9cbd63e9225a` |
| Review SHA256SUMS | `1c0cc3a52c8f5e25cd8133b669fd2af88274e81b0c63f652044b8117da1bd068` |

The [connection reuse change](experimental-setup.md#dev35-connection-reuse)
affects online source setup. The offline archives include the same
installer code with downloads disabled. Only that script, the SBOM and
the inner manifest changed in each archive. All 221 review manifest
entries matched, six XML SBOMs validated, and the private-content check
covered 593 text records. Dependency wheels were checked by lock only.

Both ARM64 archives passed the [offline rehearsal](../tests/offline_cli.py):
235 Mac and 233 Linux checksums, installation, doctor, synthetic scan,
refusal of stale approval, offline repair and removal. Linux observed
the two grandchild controls and no covered network notifications during
the rehearsal. The Mac check did not trace all descendants.

### Dev35 notice build · hashes superseded

| Artifact | SHA-256 |
|---|---|
| macOS ARM64 experimental archive | `20e824f0859a2703964209e071c9779614e7d262ddcc20ead87715f619ec2ad8` |
| Linux ARM64 experimental archive | `63f6a58079124dcbc86d2d5ac46bbadd6ba73960035f8a57b6c650c12885deae` |
| Wheel | `01006d47d9f1437cf5b2822de4fd819e079f58fbc4e6470102f64da89d0fff8b` |
| Source distribution | `05b2695294d720bb8a3b0f0f8e0534162d7a07dd0269ad61da46955c85489b87` |
| Checkout setup script | `e2fc3e4741734c22f3d7053ce0391bba39467b0b8cf2c5760acc6d3e4f328f83` |
| Review SHA256SUMS | `f0440c12ccc95897f79985f2b04d796f2a9b9e36171cc9db66138f2f58693f7c` |

### Linux native notice coverage

Both Linux inventories and CycloneDX reports now associate every
[private companion](#dev35-linux-companion-libraries) with a notice:
six files on ARM64 and eight in the x86-64 candidate. The generator
checks exact wheel and member digests. A reference records what the
source or wheel declares, not permission to redistribute a binary.

| Wheel | Notice matched to the library | Limit |
|---|---|---|
| NumPy 2.5.5 | LICENSE.txt lines 40–44, 76–80 and 131–135 name OpenBLAS, LAPACK and the GCC runtime for the same OpenBLAS file pattern. | Separate declarations, not a single license for the library. |
| SciPy 1.18.1 | LICENSE.txt lines 41–45 and 77–81 cover the OpenBLAS filename. | The libgfortran and libquadmath patterns on lines 133 and 918 end in `.so`. They do not literally match the versioned filenames. Those records retain the reference and an unresolved status without assigning terms. |
| google-crc32c 1.9.1 | The offline ARM64 archive adds the unmodified [CRC32C component notice](#crc32c-source-notice), separate from the Python wrapper. | The wrapper's [manylinux script](https://github.com/googleapis/google-cloud-python/blob/bcd86daa8d18df77ecf9f05d1538a8ccc81b9b10/packages/google-crc32c/scripts/manylinux/build_on_centos.sh#L33-L44) requests a shared library and [bundles dependencies](https://github.com/googleapis/google-cloud-python/blob/bcd86daa8d18df77ecf9f05d1538a8ccc81b9b10/packages/google-crc32c/scripts/manylinux/build_on_centos.sh#L80-L83). That does not independently identify every binary input. |

All 41 release tests passed. Six XML SBOMs validated, all 221 manifest
entries matched and the private-content check covered 593 text records.
Dependency wheels were checked against locks only. Compared with the
previous archives, the Linux member changes were the CRC32C notice,
inventory, SBOM and manifest. Only the SBOM and manifest changed on Mac.
The [advisory comparison](#openssl-advisory-comparison) still returned 20.

Both revised ARM64 archives passed offline setup, doctor, synthetic
template checks, refusal to reuse a PASS with a missing scanner library,
repair, fresh verification and default removal. The Mac rehearsal checked
235 entries and the Linux rehearsal 233, each with 90 dependency wheels.
The Linux observer detected both grandchild controls and no covered
notifications during the exercise. Full Mac process-tree observation
remains open. No x86-64 installer was built or run.

### First dev35 archives · hashes superseded

The original runtime measurements and removal checks used these files.
Keep their identifiers for comparison, not for new installations.

| Artifact | SHA-256 |
|---|---|
| macOS ARM64 experimental archive | `aef6ce18731f9c7844f15640c27c3d21f2087c1bccdcf8456e3ddca3c7337437` |
| Linux ARM64 experimental archive | `56d11a636272f5827487219cb739addd9fd3b401d92a35a99f1516a38353964d` |
| Wheel | `01006d47d9f1437cf5b2822de4fd819e079f58fbc4e6470102f64da89d0fff8b` |
| Source distribution | `05b2695294d720bb8a3b0f0f8e0534162d7a07dd0269ad61da46955c85489b87` |
| Checkout setup script | `e2fc3e4741734c22f3d7053ce0391bba39467b0b8cf2c5760acc6d3e4f328f83` |
| Review SHA256SUMS | `d7d6f3c15fceb34ad4ab31cfeafbb384cd5c1e65e61ca4529d2bff8f0bd6ee76` |

All 221 manifest entries matched. The private-content check covered 592
text records and verified dependency wheels against their locks only.
The runtime dependencies did not change. The native advisory comparison
returned 20 with the same results as [the earlier review](../results/native-advisories-dev26.json).
Verifying a scanner's bytes cannot resolve those advisory matches.
See [native scanner checks](platform-support.md#dev35-native-scanner-checks).

### Reproduce the Mac YARA trial

This is a developer check for the [optimized candidate](#mac-yara-scanner-comparison),
not an installation method. Use the already [reviewed source archive](#mac-yara-source-experiment)
and build wheel, with their original filenames, in a local directory:

- `yara_python-4.5.4.tar.gz`
- `setuptools-84.2.1-py3-none-any.whl`

From the trusted checkout on the same Apple Silicon toolchain, run:

    /opt/homebrew/bin/python3.12 -IB tests/mac_yara_build.py /path/to/inputs

The [reproduction test](../tests/mac_yara_build.py) checks both hashes
before unpacking either input. This default command runs the pinned upstream
build script and compiler, **not** an AI model or the resulting scanner.
Each build uses a fresh temporary environment without pip. The Mac profile
limits filesystem access, executable paths and network operations. Controls
check a local write and read, refusal to read or overwrite a sibling marker,
and loopback bind denial after an unrestricted bind succeeds. This is not
a hermetic toolchain: the interpreter, system libraries, SDK and compiler
come from the host. Temporary outputs are discarded.

22 December 2026 · macOS 27.3, Homebrew CPython 3.12.16, Apple clang 21.
Two clean builds in different directories, one with a space in its name,
produced the same 205,095-byte wheel as candidate C. Each matched:

| Object | SHA-256 |
|---|---|
| Local wheel | `8137e8ea42b266798d52358e3ea514b15be25474a368d71abb20e988f408ba63` |
| Native extension | `bd55ddbd3487ac8ce367d4712517c62f2bed546f881e0aec620091028960e2e8` |

With Clang's `-MMD` flag, each of the 55 linked objects had a dependency
file from its actual compilation. All 130 [indexed source hashes and
per-file counts](../results/mac-yara-source-scope-dev34.tsv) matched the
earlier replay, including the 21 zero counts. The check counts the binding
and files under `yara/`, not system headers or retained machine instructions.
Changing one byte in either input separately stopped the test before build.

This does not qualify the candidate for installation, resolve notice
obligations or prove compatibility on macOS 15. The candidate still
omits the hash module and PE Authenticode parser. The ordinary dev35
runtime deliberately rejects this alternative build.

### Dev35 Mac companion symbols

All 179 named imports from the five bundled libraries had a corresponding
export in the requested provider. This checks more than the library name:
a correctly named library can still lack a function the caller expects.

| ARM64 importer | Required provider | Names matched | Provider exports |
|---|---|---:|---:|
| SciPy ODR | libgfortran | 8/8 | 1,442 |
| libgfortran | libquadmath | 36/36 | 107 |
| libgfortran | libgcc_s | 19/19 | 120 |
| Google CRC32C | libcrc32c | 1/1 | 4 |
| YARA | libcrypto | 115/115 | 8,917 |

On 22 December 2026 the [native import review](#native-import-evidence--dev6)
used LLVM 23.1.8 on pinned wheel members. For importers with private
dependencies it reads undefined symbols with `llvm-nm -m -u`, maps
reviewed provider labels to full install names and checks the corresponding
ARM64 export tries with `llvm-objdump --macho --exports-trie`. A symbol
present only in another library does not count. System library exports and
Python names looked up dynamically are outside this comparison.

Two network-denied runs over all four profiles produced the same private
JSON (SHA-256 `f44e3c27f0176dcb907aed8daf8f619eb6180e61b5540d7fbac7fe4b0e82fed6`).
Removing the new Mac counts and llvm-nm digest reproduced the previous
report's data. Apple's `/usr/bin/nm` on installed files with matching
SHA-256 also confirmed the counts and provider matches. All 43 release
tests passed, including denial of missing symbols and swapped providers.

This is static evidence. It does not establish runtime binding, compatible
argument types, exercised code paths or fixes for the
[OpenSSL advisories](#openssl-advisory-comparison). The YARA wheel still
depends on libcrypto.

### Dev35 Linux companion libraries

On 22 December 2026, the [offline import review](../scripts/native_links.py)
matched the locked Linux wheel contents to the release inventories. It
compares LLVM's needed-library list with the dynamic table, separates
expected system names and checks the remaining imports against private
libraries. For these wheels, each private import must have a single
matching `$ORIGIN` search path and a uniquely named library in the same
wheel. The check rejects an unexpected search path, conflicting library
name, missing target, digest mismatch between parent and target wheels,
or a set of private libraries unreachable from any extension.

| Linux profile | Native files | Direct imports | Private imports | Distinct private libraries |
|---|---:|---:|---:|---:|
| ARM64 | 160 | 382 | 24 | 6 |
| x86-64 candidate | 162 | 421 | 26 | 8 |

Each native count includes two static archives, checked separately from
the dynamic tables. Both profiles include private CRC32C and libcrypto,
NumPy and SciPy OpenBLAS builds and two libgfortran files. The x86-64
candidate also has two libquadmath files. Two network-denied four-profile
runs with LLVM 23.1.8 produced identical output (SHA-256
`e5475759b2cd135edd76628c347d482256742c8495da1b8a2b5db46cedd33f5e`).
All 40 release tests passed. This checks declarations, not the host
loader's choices, licensing completeness or x86-64 execution.

### Dev36 Linux versioned imports

A matching filename alone cannot tell you whether the library supplies
the requested function. The [native link review](../scripts/native_links.py)
now checks the symbol name, version and kind (function or object) against
the default exports of the specific library paired above. For example,
the YARA extension requires 108 functions and seven objects from its
own libcrypto on each Linux architecture.

| Private library relationship | ARM64 matched references | x86-64 candidate matched references |
|---|---:|---:|
| YARA → libcrypto | 115/115 | 115/115 |
| SciPy ODR → libgfortran | 8/8 | 8/8 |
| SciPy OpenBLAS → libgfortran | 2/2 | 2/2 |
| Two libgfortran builds → their respective libquadmath builds | No such dependency | 35/35 each |
| Total | 125/125 | 195/195 |

These are references per importer, not unique functions. Only 3 of 24
private ARM64 imports and 5 of 26 private x86-64 imports declare version
requirements. The other 21 on each architecture still have file and
search-path checks, not symbol attribution. Version labels must identify
one declared provider within an importer. An unrelated export, a different
version or a version definition label is insufficient.

22 December 2026 · Use the [four-profile command](#native-import-evidence--dev6)
with LLVM 23.1.8. The review reads the GNU-style dynamic symbol table
from the locked wheel bytes without loading them. In the JSON, look for
`companions` entries with `versioned_symbols`. The [release tests](../tests/test_release.py)
cover truncated tables, duplicate records, hidden exports, provider
mix-ups, ambiguous labels and wrong symbol names, kinds or versions.

All 48 release tests passed. Two network-denied runs produced identical
JSON (SHA-256 `2e66a860b8caf88f53fd9ee77389e0ca4014d7d3b66281eac972a34cb5a4c2bd`).
Removing just the new counts reproduced the previous four-profile digest
recorded under [Mac companion symbols](#dev35-mac-companion-symbols).
A second view, `llvm-objdump -T` on the same pinned members, confirmed all
eight importer/provider counts and symbol matches. Both tools use LLVM.

This does not test loader selection, calling conventions, runtime
compatibility or fixes for [OpenSSL advisories](#openssl-advisory-comparison).
The x86-64 profile remains untested on native hardware.

### Dev36 Linux loader observations

**The library named in a wheel is not necessarily the one that supplies
a function at runtime.** In two SciPy import orders, glibc resolved two
OpenBLAS references through a different bundled Fortran library than the
one named in the dependency table. Both libraries matched their inventory
hashes. This needs compatibility review. It is not evidence of malware
or a finding against a model.

[Sanitized binding counts](../results/linux-bindings-dev36.json) ·
22 December 2026 · Debian 13 ARM64 container, glibc 2.41, CPython 3.12.13.
Two network-disabled runs produced identical summaries. The expanded
controls imported a fixed list of trusted modules in forward and reverse
order, each in a fresh process. This changes the explicit import order,
not necessarily the order of every transitive import.

| Input | Loaded wheel images | Direct pairs observed / declared for loaded importers | Other pairs | Distinct bindings to bundled libraries |
|---|---:|---:|---:|---:|
| Inert Python comment | 5 | 3/3 | 0 | 172 |
| Single-tensor GGUF | 10 | 3/3 | 0 | 172 |
| Single-tensor Safetensors | 10 | 3/3 | 0 | 172 |
| Expanded imports, forward | 84 | 22/24 | 2 | 7,362 |
| Expanded imports, reverse | 84 | 22/24 | 2 | 7,362 |

For all three scans, YARA bound 115 symbols to its own libcrypto and
two NumPy extensions bound 57 to NumPy's OpenBLAS. None of those scans
loaded the two SciPy Fortran libraries. The expanded controls alone
showed these differences:

- SciPy OpenBLAS named the library starting with `libgfortran-daac5196`
  but bound two symbols to `libgfortran-e1b7dfc8`. The former also bound
  211 symbols to the latter. Both ship with the same SciPy wheel.
- No binding from SciPy's `_fblas` to its named Fortran library appeared.
  A declared dependency need not supply a symbol during this test.

To repeat in the disposable Linux ARM64 wheel environment, use the
[static report above](#dev36-linux-versioned-imports) and matching
[dev36 inventory](#dev36-packaging):

    /path/to/venv/bin/python -IB tests/native_images.py /path/to/linux-arm64/inventory.json --linux-bindings /path/to/links.json

The [probe](../tests/native_images.py) verifies the report digest and
all 160 native inventory members, then enables glibc binding diagnostics
only for the isolated test processes. It counts distinct symbol records
per importer and provider, excluding self-bindings and system providers.
The summary flags differences with `review_required`. A successful
probe means it collected evidence, not that every relationship matched.
No raw loader trace is published. The counts do not show how often a
function ran, prove ABI compatibility or settle licensing. Do not remove
a bundled library based on these results.

### Dev35 ARM64 worker images

The [shared probe](../tests/native_images.py) compared fresh, isolated
workers on [Apple Silicon](../results/mac-images-dev35.json) and
[Debian 13 ARM64](../results/linux-images-dev35.json). It uses dyld on
macOS and [dl_iterate_phdr](https://man7.org/linux/man-pages/man3/dl_iterate_phdr.3.html)
on glibc. For each target, run the probe twice from the matching disposable
wheel environment with the verified target inventory:

    /path/to/venv/bin/python -IB tests/native_images.py /path/to/target/inventory.json

| Inert input | Mac wheel images | Linux wheel images |
|---|---:|---:|
| Python comment | 4 | 5 |
| GGUF with one tensor | 9 | 10 |
| Safetensors with one tensor | 9 | 10 |
| Import control, not a scan | 12 | 35 |

Both runs on each platform produced identical JSON. The probe checked
all installed native file digests before and after each run. Each final
snapshot included every declared private companion of the wheel images
observed there. The positive controls imported all five Mac and six
Linux companions; Linux also imported scipy.linalg explicitly. Control
counts therefore do not compare equivalent scanner workloads.

**YARA's bundled libcrypto appeared in all three scans on both platforms.**
Linux also loaded NumPy's OpenBLAS. The Mac observations matched dev29.
The [OpenSSL review](#openssl-advisory-comparison) remains open. A loaded
library does not establish that an affected function ran. Final snapshots
can miss transient loads and do not establish symbol resolution or what
other formats will load.

### Dev35 Mac YARA replacement trial

**Private experiment, not an installer option.** The [optimized local YARA
build](#mac-yara-scanner-comparison) removed one library from the final
worker snapshots without changing the 29 normalized fixture results.
This does not make the Python environment OpenSSL-free.

| Inert input | [Standard dev35](../results/mac-images-dev35.json) | [Local trial](../results/mac-images-dev35-trial.json) |
|---|---:|---:|
| Python comment | 4 | 3 |
| Single-tensor GGUF | 9 | 8 |
| Single-tensor Safetensors | 9 | 8 |
| Import control | 12 | 11 |

On Apple Silicon, macOS 27.3 and CPython 3.12.16, the only difference
in the lists of loaded wheel images was the absence of YARA's bundled
libcrypto. A separate Homebrew libcrypto 3.5.10 was still visible in all
three scans in both environments. These are end-of-run observations, not
a trace of every call or evidence that all advisories have been resolved.

The trial used a disposable copy of 8d2f4a7. It changed only the Mac
YARA wheel pin and local source label, the corresponding runtime lock
and native member checks, and the application version for the wheel.
The separate offline test installer accepted only local wheels and
pinned that wheel and the revised lock and source list. The public
installer does not accept this build. No change to either scanner's
inspection logic was required.

| Review input | SHA-256 |
|---|---|
| MAVRIS 1.1.0.dev35+yara15opt wheel | `ced3c987edc5551533f4d1ce91900eb05c836781284823688aa38dc4eadd5992` |
| Local YARA 4.5.4 wheel | `8137e8ea42b266798d52358e3ea514b15be25474a368d71abb20e988f408ba63` |
| Normalized wheel cases, both builds | `79b344e62553f970f463446817053965e231ec550bacfe433d1303bc0831a0f8` |

The trial requires the earlier Mac inventory with SHA-256
`daad3aac16f09b9ce0ec0bfbc0a9879cec24b9a21f32914d4abcf30dd566fece`,
before the Rust reference fields were added. It intentionally rejects
the newer inventory.

For the trial only, run the [probe](../tests/native_images.py) from the
reference checkout with the separate trial environment's Python:

    /path/to/trial/bin/python -IB tests/native_images.py --mac-yara-trial /path/to/dev35/macos-arm64/inventory.json

This mode requires the exact standard inventory and trial lock. It checks
the replacement extension, requires the old library directories to be
absent and verifies all 158 native members before and after the probe.
Two trial runs matched. Both cross-checks failed as required: the trial
mode refused the standard environment and normal mode refused the trial.
The standard Mac probe reproduced the published result.

All 33 signature tests passed in the trial environment. The
[upgrade and reuse checks](experimental-setup.md#dev35-scanner-replacement)
also passed. The trial omits the optional hash module and PE Authenticode
parser. The tested cases do not establish equivalence for all YARA users,
compatibility on macOS 15, redistribution rights or approval of the build
and delivery process.

### Rust references in the release SBOM

The release builder now binds the [PickleScan review](#picklescan-rust-source-notices)
to the target, wheel name, version, source URL, wheel digest and exact
native member name and digest. A different build requires a new review.
The source inventory reproduced byte for byte from the pinned offline
inputs. Its SHA-256 is
`9f270b696fcc49b354547cefe2f63cbff6d3b692e9edeaea0d5bfdb930b9fd77`.

In `inventory.json`, open `modelaudit-picklescan.rust_reference`. In
CycloneDX JSON or XML, look under the native extension for properties
starting with `mavris:rust:source:`. Each crate record contains its
source URL, archive hash, declared license expression, notice hashes,
lockfile basis and a flag for a version string observed in this binary.

| Wheel target | Source references | Version markers observed |
|---|---:|---:|
| Apple Silicon | 19 | 7 |
| Linux ARM64 | 19 | 8 |
| Linux x86-64 candidate | 19 | 8 |
| Windows x86-64 candidate | 19 | 5 |

The 19 references comprise 14 companion lock entries and five Rust
library references. They are marked `SOURCE_EVIDENCE_ONLY`, not added
as confirmed dependencies. A version marker is not a linker record.
The 42 crate notice hashes do not deliver the license texts. Native
linkage, applicable terms and redistribution clearance remain open.

All six XML files validated against the CycloneDX 1.6 schema. The
builder compared the properties in JSON and XML with the inventory.
All 46 release tests passed. Removing only the new Rust reference
field reproduced the prior parsed runtime inventories. The two build
inventories were unchanged. The private-content check covered 593 text
records; dependency wheels were checked by lock only. All 221 review
checksums matched.

The previously pinned PyPI snapshot returned no matches or unresolved
comparisons for 97 releases against the new manifest. The separate
[OpenSSL comparison](#openssl-advisory-comparison) still returned 20
and reproduced the prior advisory report exactly. These were offline
rechecks, not a refresh of either database.

Both ARM64 offline archives passed the [installed notice checks](experimental-setup.md#dev35-notice-delivery-checks)
again. The Mac run also exercised scanner repair and the changed-template
example. The network-disabled Debian container exercised reset, history
retention on reinstall and confirmed removal. The nine Python advisory
regressions passed.

### Mac YARA trial: package decisions

The [dev35 trial](#dev35-mac-yara-replacement-trial) passed the same
172 audit tests as the standard Mac build. The trial also passed 32
evidence checks with one Linux-only skip. The two test files were
byte-identical to the standard suite. The trial's worker image report
reproduced the earlier result, including the absence of the YARA wheel's
libcrypto. This does not resolve other OpenSSL dependencies.

To compare the installed wheels, run each disposable environment's
Python with `-IB tests/comparison/yara_package.py` from the checkout.
The [package exercise](../tests/comparison/yara_package.py) invokes
Doctor and five Full assessments with synthetic reference hashes in
a temporary home. The two builds returned identical normalized results
for all five cases, including the complete list of finding IDs.

| Inert input | Radar YARA hit | Decision on both builds | Reason |
|---|---|---|---|
| Valid GGUF with ordinary template | No | PASS | No finding within the test scope |
| One template marker | No | REVIEW | Radar's separate template check flagged it |
| Two template markers | Yes | REVIEW | Both template and YARA observations survived |
| Unsupported GGUF version with markers | Yes | INCOMPLETE | Version coverage was unavailable |
| Out-of-bounds tensor with markers | Yes | BLOCK | Structural failure took precedence; coverage gap retained |

These are regression controls, not blind accuracy estimates. The
single-marker input is a negative control for the YARA rule only.
An unsupported version limits coverage; unlike an out-of-bounds
tensor, it does not prove a malformed structure. No model or embedded
command ran. No detection here establishes historical execution.

### Dev39 Mac YARA replacement trial

The [standard build](../results/mac-images-dev39.json) and the
[private trial](../results/mac-images-dev39-trial.json) produced identical
normalized results on 30 CLI cases and the [five package controls](#mac-yara-trial-package-decisions).
The installed trial passed 179 audit tests. These are fixture results,
not evidence of equivalent detection on arbitrary inputs.

On macOS 27.3, Apple Silicon, Python 3.12.16, two runs per build reproduced
the respective dev35 image lists. The only image removed in the trial was
YARA's bundled libcrypto. Homebrew libcrypto 3.5.10 was still loaded in
the three scanner cases. This does not resolve the other native dependency
reviews. The optimized scanner omits optional hash and PE Authenticode
functionality. It is not approved for distribution or enabled in the installer.

| Input or normalized result | SHA-256 |
|---|---|
| Standard Mac inventory for 36ce4e6 | `074410499fbf8fa29917293666d4c3c88ce78e784e64536e4830fa279591b52b` |
| MAVRIS 1.1.0.dev39+yara15opt wheel | `83cfac417d2ab33b516022b19dd5a05b7f42748c28379aae3d9fd54b586c5678` |
| 30 CLI cases, both builds | `b76cb6a54a8b2dca8792c0b0dfdffd7aa6be1df9e1a703a39b09e56aa90ddf10` |
| Five package cases, both builds | `5508844186ba16ce5c0905bed0845a007f4a1aba4aad4ce3f9436f08ea5c78d7` |

Both trials use the same local YARA wheel and dependency lock. To prevent
a result being attributed to the wrong application, the [probe](../tests/native_images.py)
now pairs each standard inventory with the matching trial's package files
and distribution METADATA. It checks those files before and after the
measurement, excluding generated top-level bytecode. The dev35 and dev39
pairs are not interchangeable. The checkout must also match the reference
installer pins. Neither mode accepted the opposite environment.

### Dev39 signed-pack verifier images

Replacing YARA does not remove the cryptography dependency. The
[installed verifier](../signatures/verify.py) uses a raw Ed25519 public
key to check the manifest. In [six local runs](../results/pack-images-dev39.json)
(two per ARM64 environment), the valid pack reached PENDING_REVIEW and
the verifier rejected a one-byte whitespace change to the signed manifest
as an invalid publisher signature. No indicator was activated.

| dev39 environment | Wheel images after verification | Separate Homebrew libcrypto |
|---|---|---|
| macOS 27.3 | cryptography Rust extension and CFFI backend | 3.5.10 |
| macOS 27.3, private YARA trial | Same two | 3.5.10 |
| Debian 13 container | Linux builds of the same two | Not measured |

The cryptography extension was absent from the source, GGUF and
Safetensors worker snapshots. It was present in the pack verifier.
The rejection followed the valid check in the same child, so the second
snapshot cannot identify libraries required by rejection alone. These
observations do not establish which OpenSSL functions ran. The
[advisory review](#openssl-advisory-comparison) remains open.

To reproduce, use the matching disposable installed wheel and inventory:

    /path/to/venv/bin/python -IB tests/native_images.py --pack-verification /path/to/inventory.json

For the private Mac build only, add `--mac-yara-trial`. The
[probe](../tests/native_images.py) signs an inert fixture in the parent
and calls the verification API in a fresh restricted child. It does not
test the entire CLI or imply that the CLI normally runs inside that
sandbox. The record retains the verifier snapshots and the SHA-256 of
each complete probe output. Repeated outputs matched within each
environment; scanner image lists matched the earlier Mac dev39 and
Linux dev35 records.

### Reproducing the dev39 comparison wheels

At checkout `4f28a85` the [offline reproduction test](../tests/mac_yara_build.py) can
rebuild the standard and [private trial](#dev39-mac-yara-replacement-trial)
application wheels from the same dev39 source distribution. Supply the
two YARA build inputs described above, the original dev39 source archive
and the eight wheels listed in its Mac build lock:

    /opt/homebrew/bin/python3.12 -IB tests/mac_yara_build.py /path/to/inputs \
        --application /path/to/mavris-1.1.0.dev39.tar.gz /path/to/build-wheels

The test verifies the source archive before extracting it. It checks each
build wheel against the enclosed lock before unpacking it in a temporary
environment. After reproducing the standard wheel, it changes only the
temporary Mac scanner pins, source label and application version. No
trial wheel is installed or exported by this command. A separate
[opt-in recovery test](experimental-setup.md#restoring-the-original-scanner-after-activation)
installs both builds in a temporary home. The application builds use the
reference wheel timestamp (2020-02-02 UTC), not the compiler build epoch.
Using the latter reproduced the individual files but not the ZIP digest.

22 December 2026 · Apple Silicon, macOS 27.3, Homebrew CPython 3.12.16.
Two fresh YARA builds matched each other and the original local candidate.
Both application wheels matched their respective references byte for byte:

| Artifact | SHA-256 |
|---|---|
| Input source distribution | `8fd9d1c212dc8f5cbbc6a3111c2d190a02e0540cc175afbc2c320d2f1eea2433` |
| Standard wheel | `eba26e94583516c0f431298dff624ab795e5f39102d05f01b7fa1356e3a9e380` |
| Trial wheel | `83cfac417d2ab33b516022b19dd5a05b7f42748c28379aae3d9fd54b586c5678` |

Separate negative controls appended one byte to the candidate YARA wheel,
the application archive and the Hatchling wheel in turn. All three inputs
were refused. This demonstrates repeatability on the tested host, not
independent build attestation, redistributability or a qualified installer.

### Generated YARA parser notices

The [six generated parser files](../results/mac-yara-source-scope-dev34.tsv)
in the YARA source input carry the Free Software Foundation's Bison notice.
The [preserved text](../LICENSES/YARA-Bison.txt) is the first 32 lines
of [grammar.c](https://github.com/VirusTotal/yara/blob/7ff39042be5c63682a037e13a75221d59393cf8b/libyara/grammar.c#L1-L32).
All three C prefixes matched byte for byte. The three headers say
“interface” instead of “implementation” in the description. The
[reproduction test](../tests/mac_yara_build.py) checked all six against
the compiler inputs in two fresh local builds.

The [Bison exception](https://spdx.org/licenses/Bison-exception-2.2.html)
concerns incorporating the skeleton into a larger work, with a specific
restriction for parser generators. The inventory records
`GPL-3.0-or-later WITH Bison-exception-2.2` for the skeleton alone.
MAVRIS uses YARA to scan data, not to generate parsers. This source
reference does not identify the exact inputs of every published wheel.
The Mac ARM64 and both Linux inventories and their CycloneDX reports
carry this reference. The Windows candidate lacks the corresponding
binary evidence and does not inherit that attribution by assumption.

**22 December 2026 · dev39 unsigned local rebuild.** Only the additional
notice, setup script, inventory, SBOM and manifest changed inside each
ARM64 archive. All 222 outer checksums matched, six CycloneDX XML files
validated and 596 text records passed the privacy check. Dependency wheels
were checked by lock only. The 51 release tests and the targeted staging
test passed. These checks do not authorize redistribution.

| Artifact | SHA-256 |
|---|---|
| macOS ARM64 experimental archive | `7873441bf1b462871604e8596b604a6653bef47b26ce2629c9e3bf3a4df75fe7` |
| Linux ARM64 experimental archive | `e8f6631d57583dc9ec9a7e24d63c550c58732d1a56edaacc4656aaacabf290ac` |
| Checkout setup script | `73d0324430c2b2cb6d92e17684ba89d856bef95b88488169dffd85c8322810b2` |
| Review SHA256SUMS | `68aa782e18d651df8d4f84d10abd6892f00dd56251a43e3a73b739f1840840b3` |

### Dev39 preflight revision

**22 December 2026 · Unsigned test archives.** This revision supersedes
the [parser notice build](#generated-yara-parser-notices) for setup only.
Both earlier ARM64 archives passed the disposable offline lifecycle,
including repair and removal. The new checkout [checks for missing
local inputs before prompting](experimental-setup.md#when-setup-cannot-proceed).
Inside each rebuilt archive, only the offline setup script, CycloneDX
JSON and checksum manifest changed. All 222 outer checksums matched.
The privacy check covered 596 text records and verified dependency wheels
against their locks only.

| Artifact | SHA-256 |
|---|---|
| macOS ARM64 experimental archive | `6c474889dee9bd3434465b9ba693359442970b36aafc3b7cf777146be07ca0aa` |
| Linux ARM64 experimental archive | `e6664211a2655babfb7052c0025276a2e59aee568a218d5ef9c9b30311e0d35c` |
| Checkout setup script | `95d5be61a18f3e0b319708aced07bb7421af20be341b0d250a44cffd75542d9b` |
| Review SHA256SUMS | `bca10f85b65418da754188306060cfc7737e400b797ccfa31c77377f90f0e9cb` |

Both revised archives passed [offline lifecycle checks](../tests/offline_cli.py)
in temporary homes on Apple Silicon and local Debian ARM64. Each checked
90 wheels, both CLI names, synthetic assessments, cache reuse, damaged
native library recovery and removal. Installed supplemental notice counts
were 11 on macOS and 9 on Linux. On the Mac, 31 selected setup tests and
51 release tests passed. The lifecycle tests do not establish the absence
of network attempts throughout the process tree.

## Dev40 packaging

**22 December 2026 · Unsigned, local test builds only.** Two builds
without network access produced byte-identical wheels and source
distributions on the same Mac. This does not establish reproducibility
on other hosts or authenticate the publisher. The runtime locks did not
change. The [native dependency review](#openssl-advisory-comparison)
remains open.

| Artifact | SHA-256 |
|---|---|
| Python wheel | `d08072023bf442d5b0ce333d39a2cce8f9056dc0140ef6c51ca98158736a3458` |
| Source distribution | `2c8cf16a149a546d45e1f24fb7af6a6c2735db481ec80fae803d9ef715c11978` |
| macOS ARM64 experimental archive | `f6a67fb698bfbef5bcfdf209d3c86fcf5ed0b529eb325d66d5ba444f81a53d63` |
| Linux ARM64 experimental archive | `d7421f12df7aae507ec261658eb1fa2b1363f6892f2f8985992bda30d1b61edf` |
| Checkout setup script | `73443ae8f1939915bef9d996d06f2323506006299fe9a222b7aea88072732a22` |
| Review SHA256SUMS | `3c51de972434c1d95896fe4927368203fadc77c8d601883e8692a3a035a721b4` |

All 222 outer checksums matched. The privacy review checked 596 text
records and verified dependency wheels against their locks only.
The Mac passed 51 release tests and 31 selected setup tests. These
exclude deliberate process termination and crash probes.

Both ARM64 archives passed the [offline lifecycle](../tests/offline_cli.py)
in temporary homes. Each checked 90 wheels, rejected missing, changed
and external wheels, exercised both commands and repaired a missing
native library before uninstalling. Neither installer launched an audit.
In the local Debian container the network observer saw no covered
attempt during installation. It caught the ignored error control and
all six loopback operations before and after the exercise. That
observation does not extend to the Mac.

### Dev40 private Mac installer

**Candidate for Mac release testing, not redistribution.** The private
`1.1.0.dev40+yara15opt` installer omits YARA's bundled libcrypto,
optional hash module and PE Authenticode parser. The standard preview
has not changed. The trial's worker snapshots still showed Homebrew
libcrypto 3.5.10, and the pack verifier loaded the cryptography
extension. Those dependencies require separate review.

On macOS 27.3 ARM64 with CPython 3.12.16 the replacement passed 182
audit tests and 33 pack tests, including inert positive and negative
controls for all four bundled Radar rules. Its 30 normalized CLI results
matched [dev40](../results/STATUS.md#dev40-shard-index-recheck).
These controls support the current rules, not arbitrary YARA modules.
A same-name wheel with the wrong digest was refused. Switching to
the replacement and back forced fresh verification, then allowed reuse.
All eight test runs remained available after restoration.

To reproduce the private build, use a locked Mac review environment
with the [build inputs](#reproducing-the-dev39-comparison-wheels)
but the dev40 sdist and [dev40 review directory](#dev40-packaging).
The [builder](../tests/mac_yara_build.py) requires that exact review
manifest. It uses the existing release exporter. No production lock or
installed application is modified.

    python3.12 -IB tests/mac_yara_build.py /path/to/inputs \
        --application /path/to/mavris-1.1.0.dev40.tar.gz /path/to/build-wheels \
        --bundle /path/to/review /path/to/runtime-wheels \
        evidence/mavris-1.1.0.dev40+yara15opt-macos-arm64-experimental.tar.gz

The trial wheel SHA-256 is
`97c02b4dc56b3a5092c606692ec477fdf6371c15bae2abcfb4015c296aa22550`.
The CycloneDX export has 92 components, 165 dependency edges and 158
native files. Two local archives differed only in the SBOM serial number
and timestamp and the resulting checksum manifest. Verify the digest
for the exact archive under test.

The [offline rehearsal](../tests/mac_offline_controls.py) on archive
`d989ae4d78ca9c2d186275fbf6a9c5a52c8495557d9f640c3c8bc1a79732f2af`
verified 235 manifest entries, 90 wheels, 141 installed notice files
and ten supplemental notices. Installation, doctor, synthetic scans,
refusal to reuse a result after the scanner was removed, offline repair
and uninstallation passed. The entire rehearsal took 53.96 seconds,
not an installation-only time. The [Mac network observation limit](experimental-setup.md#mac-provisioning-descendants)
still applies.

### Managed Mac archive: shipped scanner

**22 December 2026 · private dev40+yara15opt.** The updated
[managed installer](experimental-setup.md#apple-silicon-managed-installer)
is 684,103 bytes, SHA-256
`adddce6350b437b5b2c8e7ff5b5fedb95474f0b727002a79bdeb7e8626250423`.
The two wheel digests have not changed. The archive now distinguishes
the two shipped wheels from 88 downloads, identifies the local build
options and links directly to the five YARA component notices.

The [binding tree](https://github.com/VirusTotal/yara-python/tree/74920b6da9a70a162b3bdc41b30e4af02e5c7dff)
pins the [engine tree](https://github.com/VirusTotal/yara/tree/7ff39042be5c63682a037e13a75221d59393cf8b).
The binding source, setup script and [license](https://github.com/VirusTotal/yara-python/blob/74920b6da9a70a162b3bdc41b30e4af02e5c7dff/LICENSE)
matched the upstream Git objects. The wheel contains the same license.
All 108 engine inputs with a nonzero [compiler count](../results/mac-yara-source-scope-dev34.tsv)
matched the corresponding upstream blobs, including the six files
[without individual headers](#mac-candidate-source-coverage).
The project [COPYING](https://github.com/VirusTotal/yara/blob/7ff39042be5c63682a037e13a75221d59393cf8b/COPYING)
also matched. These are provenance checks. They do not independently
settle the scope of the project license for those six inputs.

The [builder](../tests/mac_yara_build.py) checks the source inventory
digest and both reconstructed extensions. The only direct dylib reported
by `otool -L` was libSystem. Embedded code is accounted for separately,
including the [TLSH terms](#yara-engine-credits-and-tlsh) and
[Bison exception](#generated-yara-parser-notices).

The [online rehearsal](../tests/mac_managed_cli.py) checked all local
notice links in the archive and verified 141 installed notice files,
10 supplemental texts and 158 native files by digest. Installation took
21.84 seconds. Both commands, Quick, all four template controls and
uninstallation with registry preservation passed. This is not approval
to redistribute the complete offline dependency set.

### YARA project notice scope

For the pinned Mac build, apply the upstream
[BSD-3-Clause project notice](https://github.com/VirusTotal/yara/blob/7ff39042be5c63682a037e13a75221d59393cf8b/COPYING)
to the [six compiler inputs without individual notices](#mac-candidate-source-coverage).
They are upstream project files. The reviewed revision has one project
COPYING file, no nearer license file, and no competing terms or external
origin identified for those six. This assessment does not rely on the
terms of neighboring C files.

As a cross-check, the six SHA-256 values matched both Debian source
packages [4.5.2-1](https://deb.debian.org/debian/pool/main/y/yara/yara_4.5.2-1.dsc)
and [4.6.0-1](https://deb.debian.org/debian/pool/main/y/yara/yara_4.6.0-1.dsc).
The source and packaging archives matched their respective descriptor
hashes. Both copies of debian/copyright classify upstream files under
BSD-3-Clause. This corroborates the assessment; Debian does not grant
the upstream rights. Keep the more specific notices for other inputs.

The builder checks the six paths against the pinned compiler inventory
and lists them in the archive notices, inventory and SBOM. The package
includes YARA's copyright, conditions and disclaimer. Do not imply
endorsement. Recheck on source or build changes.

**22 December 2026 · updated private managed build.** Archive SHA-256
`bc0123255118a0d2259329fdf409d34b7f235a098c30706f0502e2296363d5db`
(684,217 bytes). All 147 manifest entries matched. The managed test
installed in 23.13 s, removed the disposable launch link, observed
upgrade refusal (40) and restored both working commands with repair
(24.68 s). The 158 native files and 151 notices matched before and
after repair. Registry, configuration and report bytes survived the
refused upgrade, repair and removal. This resolves the six-file scope
question only, not the distribution gate as a whole.

### Apple Silicon managed preview 1 · 22 December 2026

This distribution decision covers only the unsigned managed archive
`mavris-1.1.0.dev40-macos-arm64-managed-preview.1.tar.gz` (683,750 bytes,
SHA-256 `7332dfdebee7fac27a422d715eaab4da1348bccbdfce0628afb82f2b2fc29123`).
It supersedes earlier private-build holds only for these exact inputs:

- MAVRIS `1.1.0.dev40+yara15opt`, original work under Apache-2.0. The
  [notices](../NOTICE.md) retain the unmodified Radar rules' CC BY 4.0
  attribution and source for six factual hashes. No article is bundled.
- The [reviewed YARA build](#managed-mac-archive-shipped-scanner):
  Apache-2.0 binding, BSD-3-Clause engine and individual component
  notices, including the parser exception. The builder checks both
  wheel digests and both embedded asset digests before applying this scope.
  Installer scripts, documentation, license texts, inventory and SBOM
  accompany the wheels. Other dependency wheels are fetched, not shipped.
  No offline, stable or other platform distribution is cleared here.

The managed installer uses the previously tested wheels. The checkout
build now has SHA-256
`87dddbbbb3a5e30516f5ab483f06e5d5a4d5d53853d7a688b7abd2907d22b22e`;
only METADATA (README) and RECORD changed in the standard wheel. Rebuild
the managed variant with the original dev40 inputs above, adding
`--managed --prerelease` to the bundle command and using the archive name
above. The SBOM serial and timestamp vary. Do not compare archive hashes
across builds as if they were reproducible.

On macOS 27.3 ARM64 with CPython 3.12.16 the [archive test](../tests/mac_managed_cli.py)
passed in a disposable home. All 147 manifest entries matched. Setup took
20.73 s and repair 20.78 s on this connection. The installed checks covered
158 native files and 151 notices. Both commands passed Doctor. The inert
template control passed Full with a reference, then reported BLOCK after
the change in Targeted and Full, and REVIEW without the reference.
Removal retained configuration, reports and history. These results are
specific to the tested host and do not qualify every macOS 15+ version.
