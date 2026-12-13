# Host boundaries and qualification

The [qualification sequence](qualification-plan.md) defines the targets and
25 portability controls. The [ledger](qualification/definition-of-done.md)
tracks completion. This page records which assumptions must change, not a
second test matrix.

| Target | Observed runtime | Scanner isolation | Status |
|---|---|---|---|
| macOS arm64, rc15 source deployment | 27.2.1, CPython 3.12.8, [locked scanners](../requirements.lock) | sandbox-exec with tested controls | QUALIFIED for [A18 scope](../results/COVERAGE.md#a18--macos-engineering-qualification-13-december-2026) |
| macOS arm64, 1.1 development | same host, same dependency versions | same provider | EXPERIMENTAL |
| macOS x86-64 | No native result | Unverified | NOT_TESTED |
| Linux x86-64 and arm64 | No native result, no approved target locks | No qualified provider | NOT_TESTED |
| Windows x86-64 and arm64 | No native result, no approved target locks | No qualified provider | NOT_TESTED; ARM64 conditional |

Unknown platforms and architectures are UNSUPPORTED. Recognition does not
permit operation. In 1.1 development, unsupported host combinations stop
before opening the audit database. Linux libc identification is descriptive:
absence of a result cannot establish wheel compatibility. A simulated host
test is not native execution.

## Source survey and first adapter

* **Identity and cache:** app/host.py normalizes arm64/aarch64 and x86_64/AMD64.
  The run context includes OS version, architecture, Python implementation
  and version, filesystem API availability and RSS provider. These feed
  the policy key alongside scanner versions, dependencies and isolation.
  API presence alone does not establish filesystem security.
* **Services:** the existing macOS state binding, runtime log locations,
  locking, process limits and RSS query now live in host.py. The installed
  legacy state location must never be selected by guessing from a new path.
  Keep a single registry. The source-test fallback is not a wheel state path.
* **Discovery:** app/discovery.py still has home, shared and system roots,
  runtime configuration, LM Studio invocation, mount checks and exclusions
  specific to macOS. Replace those with location providers before enabling
  any other target. Preserve explicit-root failure reporting.
* **Files:** discovery, incidents, indicators, triage and worker use no-follow
  descriptors, POSIX file identities, flags and positional reads. Validate
  local volumes, Windows reparse points, ACLs and unreliable identities
  before sharing cached work on another host.
* **Supervision:** app/audit.py still coordinates POSIX pipes, selectors and
  pre-exec limits. app/isolation.py implements the macOS profile; worker.py
  supplies a nonwritable lexical ZIP base. Keep reviewed scanner APIs.
  Native Linux and Windows require their own verified isolation and process
  supervision, not a retry without the profile.
* **Delivery:** deploy.sh, scripts/deploy.py and the launchers assume a Mac
  venv, Unix permissions and symlinks. The current lock and its pinned digest
  are for one environment. Build and runtime pins, packaged resources and
  installation paths must be selected by target before enabling distribution.

No change to the installed rc15 executable is needed to run development
tests in the prepared environment. Do not deploy the experimental branch
over the qualified copy.

## Development evidence · 0afd7f3

On macOS 27.2.1 arm64, CPython 3.12.8 with the unchanged rc15 pins,
142 shared tests and 11 host, binding and reporting tests passed without
skips. Independent sandbox controls, disposable rule and lock drift tests
and CLI tests passed. T137 forces a host-version change and verifies a fresh
inspection. T138–142 exercise modified templates, no prior result, failed
isolation, a weight-only package with a previous block and invalid CLI scope.
The disposable CLI used an inert GGUF, a Unicode directory and a template.
It hashed only the changed sidecar during TARGETED; the prior block remained
visible and --new ran fresh checks. These are inspection-scope controls,
not a performance comparison. No changes were deployed to rc15.
