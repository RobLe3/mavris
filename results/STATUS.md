# Verification status · release candidate

The initial synthetic run exposed a duplicate logical package for a shared
Hugging Face blob. After correction all 30 specified scenarios and three additional
tests passed. See acceptance.txt. This is bounded evidence, not proof of containment.
The workstation integration scan subsequently exposed false positives involving
negative cache markers, vocabulary-only GGUF files, non-model ZIP archives with
a .bin suffix, relative vision shard paths and mixed-bit layer overrides.
Do not treat uncorrected candidate counts or structural verdicts as incident counts.
No model execution or incident investigation is part of the default run.
