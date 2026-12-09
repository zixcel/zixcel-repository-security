# Shared Topology policy pilot and future source pin

This candidate reuses this repository's Rust CLI. It does not change the active
Topology Python/mypy workflow or require a new crate/binary publication channel.

The accepted base is `d62f1a5d9dc9a7edffa3faaa9d6c6e9845181127` (#71).
The merged audit, chrono/time compatibility and native-tool pin/lock repairs are
already present; none is part of this policy-only change. Root lock additions
are limited to the TOML 1.0 compatibility parser and its required dependencies.

## Shared validation and CI

The existing `CI/test` Cargo test invocation discovers `tests/oss_topology.rs`
automatically. That Rust test exercises the public CLI over the 87 managed
fixtures, including the three explicit syntax-diagnostic contracts. The fixture
JSON is included in the source package so the regression is not lost when the
source is packaged. Existing `OSS policy/repository-policy` keeps using the
unchanged default security mode.

The local migration oracle also compares these same fixtures against the
Topology Python entry at `cd6487187f23dcab681c146a164551f591d6f267`, including
Python optimization. This comparison does not introduce Python into the shared
production/CI route. It is a separate, recorded transition validation; it is not
an automatic CI assertion that all future Python behavior remains equivalent.

Before formal adoption, run hosted PR CI on the exact shared candidate and retain
the normal security/observer checks. Check both root and standalone native locks
with warnings denied and live yanked checks. Do not treat a local result as a
hosted CI or publication result. Main CI status is a separate observation.

## Later Topology integration, outside this candidate

After the shared implementation is formally accepted, the Topology owner may
review a separate workflow candidate that checks out that exact public shared
commit (full SHA, persist-credentials=false, contents:read), verifies the lock,
builds with Rust 1.97.1 and `--locked`, and runs
`check-oss-policy --topology-v1 --root` on the explicitly selected Topology root.

Do not pin that consumer to the current base or a private candidate and assume
the flag is available publicly. Do not use `main`, a moving tag, `latest`, or an
unreviewed executable. Preserve `OSS policy / repository-policy` as the required
check name and accept the documented fixed syntax diagnostics explicitly.

Only after that separately authorized consumer validation should Topology's
Python policy modules/requirements/mypy be removed. No Topology file, production
workflow, publisher setting, GitHub setting or external application is changed
by this shared candidate.
