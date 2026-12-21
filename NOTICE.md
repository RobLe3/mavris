# MAVRIS notices

Original MAVRIS code is licensed under Apache-2.0 (see LICENSE). This does
not relicense any third-party components, rules or research assets.

## Third-party indicators

rules/radar.yar is unchanged from @Root0ne, GGUF Radar, commit
[d304306](https://github.com/Root0ne/gguf-radar/blob/d3043062b1385ec7bc8ea78a8de8a4d23416a931/rules/gguf_supply_chain_threats.yar).
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). No endorsement implied.
The six whole-file SHA-256 indicators in rules/seed.json come from the
[27 November 2026 Malspark investigation, §7.2](https://malspark.com/blog/malicious-gguf-models-hugging-face/).
They apply to the distributed GGUF files, not a publisher or model family.
Wheel sources are recorded in sources.tsv; hashes in requirements.lock.
