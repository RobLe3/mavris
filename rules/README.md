# Verified local indicator updates

The bundled campaign hashes and Radar YARA data are pinned in the application.
No network request is made by either update command. Bare `model-audit --update-rules`
checks those pins and the latest approved supplement. To load a new, reviewed
supplement use:

    model-audit --update-rules --rules-file /absolute/path/indicators.json --rules-sha256 TRUSTED_SHA256

Obtain the expected digest through a separate trusted channel. A hash from the same
untrusted download is not independent verification. A matching pin establishes
byte identity, not that an advisory is true. Rule sources are citations only:
they are never fetched. Only use public URLs, with no secrets or signed parameters.

The supplement is a UTF-8 JSON object with a positive integer `version` and an
`indicators` array. The following **schema illustration** is deliberately not
an installable indicator:

    {"version":1,"indicators":[{
      "id":"<unique short identifier>",
      "type":"<one type below>",
      "value":"<exact value>",
      "format":"<applicable artifact format>",
      "source":"<public HTTPS citation>",
      "date":"<YYYY-MM-DD or use JSON null if unknown>",
      "confidence":"<HIGH, MEDIUM or LOW>",
      "applies":"<one short statement of scope>"
    }]}

| Type | Exact value | Maximum decision caused by this match |
| --- | --- | --- |
| artifact_sha256 | Whole-file SHA-256 | BLOCK for HIGH only |
| template_sha256 | SHA-256 of exact decoded UTF-8 template text | BLOCK for HIGH only |
| payload_sha256 | SHA-256 of a complete undeclared trailing region | BLOCK for HIGH only |
| publisher | Account name | REVIEW |
| repository | Account/model | REVIEW |
| revision | Account/model@40-lowercase-hex-commit | REVIEW |
| runtime | Name@version as declared in config | REVIEW |

Digests are 64 lowercase hex characters. Supported formats: gguf, safetensors,
numpy, pickle, pytorch_zip, onnx, text, source, index, manifest, unknown, any.
Use gguf or safetensors for payload rules. The inspector hashes up to 64 MiB
of undeclared tail, both including padding and excluding verified zero alignment
when present. Larger tails retain a structural block and an explicit coverage gap.
Quick screening only compares file digests when its windows cover the whole file.
Published attack patterns also run through the pinned Radar YARA scanner on full
audits. The supplement cannot contain code, expressions, YARA, or commands.

Repository identity sources: owner-configured references and untrusted HF snapshot
path claims, never inferred publisher reputation. For runtime advisories provide
a top-level TOML table in the installed config, e.g. `[runtime_versions]` followed
by one quoted version per runtime key. A match means the declared runtime and
artifact format are in scope, not that this model was loaded or exploited.
No declared runtime means no runtime-version assessment.

Each version replaces the entire previous supplement but never removes the pinned
seed. A newer version with an empty list retires supplemental rules. History is kept
in SQLite indicator_updates. Reimport of the same version and digest is idempotent.
Older versions, changed versions with the same number, bad pins, symlinks, duplicate
keys or rules, and inputs over 1 MiB or 2,048 indicators are rejected. The rules
participate in cache invalidation. The database is local, not a tamperproof trust root.
