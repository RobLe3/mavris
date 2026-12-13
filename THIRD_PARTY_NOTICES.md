# MAVRIS · Third-party notices

**Private review copy. Not a complete redistribution notice.** The current
candidate is unsigned. No upstream endorsement is implied. See the
[attribution for shipped rules and indicators](NOTICE.md) and
[component review procedure](docs/licensing.md).

| Component | Evidence in the pinned distributions | Outstanding review |
|---|---|---|
| [GGUF Radar](https://github.com/Root0ne/gguf-radar) 0.2.0 | MIT source notice; separate CC BY 4.0 asset notice | Keep asset terms separate from code |
| [Promptfoo ModelAudit](https://github.com/promptfoo/modelaudit) 0.3.0 | MIT metadata and license text | Check bundled assets independently |
| [modelaudit-picklescan](https://github.com/promptfoo/modelaudit/tree/main/packages/modelaudit-picklescan) 0.2.0 | Own wheel metadata says MIT; no standalone license identified | Obtain matching notice and review native dependencies |
| [Safetensors](https://github.com/huggingface/safetensors) 0.8.0 | Apache 2.0 text and Apache classifier | Native linkage |
| [GGUF / GGML](https://github.com/ggml-org/llama.cpp) 0.19.0 Python package | MIT text, copyright 2023 Georgi Gerganov | Preserve the supplied text |
| [YARA Python](https://github.com/VirusTotal/yara-python) 4.5.4 | Apache 2.0 binding notice | [YARA engine](https://github.com/VirusTotal/yara) and crypto library versions, terms and notices require separate verification |
| [packageurl-python](https://github.com/package-url/packageurl-python) 0.17.6 | MIT metadata; no standalone license identified | Obtain matching notice |
| [CycloneDX Python library](https://github.com/CycloneDX/cyclonedx-python-lib) 11.14.0 | Apache-2.0 metadata | Used to generate the private SBOMs |

## Reused assets

The copy of rules/radar.yar is attributed to **@Root0ne, copyright 2026**.
See [NOTICE.md](NOTICE.md) for the recorded source revision and unchanged
status. The [original asset notice](LICENSES/GGUF-Radar-LICENSE-ASSETS.txt)
is reproduced unmodified from the pinned GGUF Radar wheel. It identifies
the YARA rules separately under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
The wheel notice does not itself authenticate a specific upstream commit.

The campaign digests in rules/seed.json are attributed to the Malspark
investigation in NOTICE.md. No license for the article's prose is implied.
The proposed license for original MAVRIS work does not replace these terms.

## Dependency inventory

This table highlights material components, not every dependency. Each
generated target inventory maps every reviewed wheel URL and digest to
its metadata, notice members and native files. The LICENSES directory
in the private evidence output contains the identified notice bytes,
named by SHA-256. Do not distribute that directory or a build until the
remaining rights and security reviews are complete.
