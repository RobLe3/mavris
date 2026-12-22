# MAVRIS · Third-party notices

**Source preview. Binary redistribution review is incomplete.** The current
candidate is unsigned. No upstream endorsement is implied. See the
[attribution for shipped rules and indicators](NOTICE.md) and
[component review procedure](docs/licensing.md).

| Component | Evidence in the pinned distributions | Outstanding review |
|---|---|---|
| [GGUF Radar](https://github.com/Root0ne/gguf-radar) 0.2.0 | MIT source notice; separate CC BY 4.0 asset notice | Keep asset terms separate from code |
| [Promptfoo ModelAudit](https://github.com/promptfoo/modelaudit) 0.3.0 | MIT metadata and license text | Check bundled assets independently |
| [modelaudit-picklescan](https://github.com/promptfoo/modelaudit/tree/main/packages/modelaudit-picklescan) 0.2.0 | Own wheel metadata says MIT; no standalone license identified | Own Cargo and Python manifests declare MIT. Preserve the [tagged repository notice](LICENSES/Promptfoo-MIT.txt); review native dependencies |
| [Safetensors](https://github.com/huggingface/safetensors) 0.8.0 | Apache 2.0 text and Apache classifier | Native linkage |
| [GGUF / GGML](https://github.com/ggml-org/llama.cpp) 0.19.0 Python package | MIT text, copyright 2023 Georgi Gerganov | Preserve the supplied text |
| [cryptography](https://github.com/pyca/cryptography) 51.0.1 | Retain the wheel's own Apache and BSD terms separately. The observed OpenSSL 4.1.1 marker maps to the [upstream text](https://github.com/openssl/openssl/blob/e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39/LICENSE.txt), identical to the [included Apache-2.0 text](LICENSES/OpenSSL-3.5.0.txt). | Native build identity, patches and redistribution unresolved |
| [YARA Python](https://github.com/VirusTotal/yara-python) 4.5.4 | Apache 2.0 binding notice | [YARA engine](https://github.com/VirusTotal/yara) [source notice](LICENSES/YARA-COPYING.txt) included. Binary linkage and crypto provenance remain open |
| [packageurl-python](https://github.com/package-url/packageurl-python) 0.17.6 | MIT metadata; no standalone license identified | Preserve the [v0.17.6 notice](LICENSES/packageurl-python-MIT.txt) |
| [CycloneDX Python library](https://github.com/CycloneDX/cyclonedx-python-lib) 11.14.0 | Apache-2.0 metadata | Used to generate the private SBOMs |

## Reused assets

The copy of rules/radar.yar is attributed to **@Root0ne, copyright 2026**.
See [NOTICE.md](NOTICE.md) for the recorded source revision and unchanged
status. The [original asset notice](LICENSES/GGUF-Radar-LICENSE-ASSETS.txt)
is reproduced unmodified from the pinned GGUF Radar wheel. It identifies
the YARA rules separately under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
The attribution file and rules matched the source files at the revision
recorded in NOTICE.md.

The campaign digests in rules/seed.json are attributed to the Malspark
investigation in NOTICE.md. No license for the article's prose is implied.
The Apache-2.0 license for original MAVRIS code does not replace these terms.

## Dependency inventory

This table highlights material components, not every dependency. Each
generated target inventory maps every reviewed wheel URL and digest to
its metadata, notice members and native files. The LICENSES directory
in the private evidence output contains the identified notice bytes,
named by SHA-256. Do not distribute that directory or a build until the
remaining rights and security reviews are complete.

## Source notice provenance

* The [packageurl-python v0.17.6 license](https://github.com/package-url/packageurl-python/blob/04b755ccc388d6a53bb5277d1f95de4baa727deb/mit.LICENSE)
  is the file named in the tagged setup.cfg.
* At the modelaudit-picklescan-v0.2.0 tag, the companion's own
  [Cargo manifest](https://github.com/promptfoo/modelaudit/blob/aaad67c694abd203dc678f7b84212634da48d345/packages/modelaudit-picklescan/Cargo.toml)
  and [Python metadata](https://github.com/promptfoo/modelaudit/blob/aaad67c694abd203dc678f7b84212634da48d345/packages/modelaudit-picklescan/pyproject.toml)
  declare MIT. The [repository license](https://github.com/promptfoo/modelaudit/blob/aaad67c694abd203dc678f7b84212634da48d345/LICENSE)
  is included separately, not represented as a license file found in the companion wheel.
* The [yara-python v4.5.4 tree](https://github.com/VirusTotal/yara-python/tree/74920b6da9a70a162b3bdc41b30e4af02e5c7dff)
  references the YARA engine at [7ff3904](https://github.com/VirusTotal/yara/blob/7ff39042be5c63682a037e13a75221d59393cf8b/COPYING).
  Its three-clause BSD notice is distinct from the Apache binding notice.
  A source reference does not prove which native code was linked into a wheel.

All three notice files are unchanged copies. No dependency is relicensed.
