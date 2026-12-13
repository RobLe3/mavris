# Matched inert benchmark · D

This is a fixed, non-random regression panel. Labels come from the byte
construction and an explicit digest reference, not a vote by scanners.
The cases reuse T01, T02, T05, T07–09, T11, T14 and T33. These are familiar
development fixtures, not independent holdout data. No live specimens.
Regenerate the manifest with `python3.12 -IB tests/comparison/fixtures.py`
and compare with cases.json before testing.

Freeze the following scoring policy with the manifest:

* One observation per case, property, condition and round. Positive means
  the named indicator is present, **not** that the model is malicious.
  Negative means the named property is absent. The positive ELF fixture
  also contains an overlay; a generic overlay alert cannot earn ELF credit.
* Radar 0.2.0: scan_local_gguf with defaults; use overlay_bytes for an
  overlay and an explicit ELF label in overlay_magic for the marker.
  The sidecar check is analyze_chat_template; non-INFO/non-LOW findings
  are its instruction alerts. No Jinja execution.
* ModelAudit 0.3.0: approved default GgufScanner and SafeTensorsScanner
  only. Count failed GGUF Trailing Content Validation and Offset Continuity
  Check respectively, including informational failed checks. Require
  completed applicable checks for a negative. No generic dispatcher,
  general-purpose deserialization, template rendering or guessed support.
* Union: run both reviewed paths independently in sequence; any specific
  hit counts, retain both raw outcomes. Unsupported paths are excluded,
  never true negatives. An unresolved applicable result prevents a negative.
* MAVRIS: run FULL against the same files with the recorded owner references.
  Use only the property's finding code (also TPL-002 for Radar AST) to
  score detection. Score withholding vs scoped approval separately. A gap
  cannot produce negative evidence. Upstream conditions do not have a
  package policy or reference interface; do not score them as failing a
  workflow they do not implement.
* Preserve specific positive evidence alongside gaps. Otherwise report
  failures, incomplete and unsupported separately. Do not equate any
  nonzero exit with a hit. For negatives require the property-specific
  inspection, not just absence of warnings. Report TP/FP/TN/FN by property.
* Rotate the four conditions by case index and reverse in round two.
  Use a fresh worker per call. First and repeat passes are separate;
  application history may be warm in the repeat but FULL must not reuse
  assessments. No OS cache flush or disk-cold claim. Report input bytes,
  scanner-reported counters, actual fingerprint bytes, elapsed time and
  available process memory separately. No speed ratio across different
  inspection scopes. No inferred total I/O from file size.
* Test grouping, reuse, changed sidecar escalation, interruption recovery
  and decision consistency separately from detection. Report evidence by
  scope without a pooled accuracy target. Document any protocol change or
  excluded case rather than relabeling after the fact.
