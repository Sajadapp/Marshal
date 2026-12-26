# ADR-0020 — Targeted source and build corrections

Decision date is December 23, 2026. The owner authorized remediation of A-01,
B-01, B-02, B-03, T-01, B-04 and I-01 from the independent source/build audit.
The pairing authority, manifest algorithm and provisioning boundaries remain
unchanged. Historical reports and evidence are preserved.

Desktop startup must resolve and validate a root before creation, preferences or
worker/UI construction. New roots are validated through existing ancestry before
creation and revalidated afterward. Preference write errors reach the UI and do
not update the saved-size marker. This provides fail-closed startup ordering,
without claiming universal filesystem race resistance.

Both build entry points use one reduced environment and explicit tool/configuration
selection. Unsupported parent build overrides cause refusal. Each command records
measured tool hashes/version output, effective child environment, source/configuration
and dependency inputs, and before/after re-enumeration. Local second-build comparison
supplies consistency evidence only. No independent compiler attestation is implied.

A shared Python PE structural inspector and equivalent native checks implement
the documented bounded policy. Public-byte fixtures are parsed without execution.
The package verifier applies a fixed versioned profile independently of manifest
membership. Profile notice paths are pinned in source and validated before joins.

The controlled CI job runs public Python and focused native gates, with optimized fixture
inspection explicit. In that step, privileged, Registry, DPAPI, certificate and signing tests
are excluded. Symlink prerequisites are reported separately.

## References

- [Cargo configuration hierarchy](https://doc.rust-lang.org/cargo/reference/config.html)
- [Cargo environment variables](https://doc.rust-lang.org/cargo/reference/environment-variables.html)
- [PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
