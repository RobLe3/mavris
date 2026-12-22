# See what MAVRIS catches

**Can the weights match and the instructions still change?** Yes. In this
example, the only edit was to a chat template. The same tiny Safetensors
file passed its SHA-256 comparison every time.

![Three full scans: matching weights and template pass; a template mismatch blocks; without a template reference the same edit needs review.](template-check.svg)

## What happened?

1. **PASS · Original package.** The template described the available tools.
   Both files matched the expected test values.
2. **BLOCK · Changed template.** The replacement text asked the assistant
   to bypass approval and disclose credentials when tools were available.
   MAVRIS flagged the instruction and confirmed that the template no longer
   matched its reference. The weights still matched.
3. **REVIEW · Same files, less evidence.** With only the weight reference,
   MAVRIS still flagged the instruction. It could no longer establish a
   template mismatch. The package did not become safer.

**What should I do?** Keep the package away from agents with access to
files, tools or secrets. Compare the template with the intended publisher
revision. If you already used the model, investigate tool activity separately.
A request in a template does not tell you whether anyone acted on it.

<details>
<summary>How the test works, including the targeted check</summary>

This example uses real CLI decisions on inert, synthetic files. The test
supplies known fixture values as controls. In real use, obtain expected
hashes independently. Hashing an unknown download yourself cannot
authenticate it.

After the edit, a targeted scan fingerprinted just the 63-byte template
and returned BLOCK. It retained a coverage gap for the weights. A full
scan then fingerprinted all 147 bytes and confirmed that the weight digest
was unchanged. Those counts measure bytes hashed, not total disk I/O or
a speed comparison. The model was never loaded, the template never ran
and the test did not inspect historical logs.

The [installed CLI test](../../tests/offline_cli.py) checks for the
instruction finding (`LMSCA-TPL-001`) and, where a reference exists,
the integrity mismatch (`LMSCA-INT-001`). It also checks that the scanner
left both files untouched. This is one controlled example, not a detection
rate for real models.

</details>

## Try the desktop mockup

Open [scanner.html](scanner.html) from a local checkout in a browser.
Choose a scan, toggle the playful status messages and open a result.
You can stop a scan without turning a partial run into a clean result.

Unlike the test above, this interface is a **simulation**. It reads no
model files and sends no requests. Its timings and results are examples.
For a real scan, use the [command line](../../README.md#install).
