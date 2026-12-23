# Changelog

## Unreleased

### Fixed

- The presets now accept package-lock files of ordinary project size.
- Tarball URLs are compared with the full package name, including the scope.
- Workspace entries, npm aliases in v2 summaries, npm override syntax, and Yarn resolution paths no longer produce wrong findings.
- Integrity values need the exact padding of their digest, and unknown algorithm names are always malformed.
- Non HTTPS resolved URLs also get the IP literal and registry findings.
- Local paths, `owner/repo#semver:` specifiers, more git transports, and more distribution tags get their own finding code.
- `satisfies` with `includePrerelease` keeps prereleases of the next version line out, as npm does.
- `package.json` and lockfile text may start with a byte order mark.

### Changed

- TypeScript declarations now type report metadata (`dependencyCount`, `lifecycleScriptCount`, `packageCount`, `installScriptCount`, `packageName`, `specifier`, `dependencyType`, `fromVersion`, `toVersion`, `comparison`) and common finding context fields (`key`, `packagePath`, `depth`, `count`, `bound`).
- `scripts/check-types.mjs` verifies that every runtime policy field and report metadata field is declared, and adds positive and negative compile-time cases for policy overrides, report metadata, and finding fields.

## 1.0.0

Initial release.

### Added

- Strict bounded SemVer 2.0.0 parser and comparator.
- Safe range parser and evaluator for exact, caret, tilde, comparison, hyphen, X-range, and union forms.
- Dependency specifier supply-chain firewall.
- `package.json` dependency, override, resolution, lifecycle, bundled dependency, and prototype pollution auditing.
- `package-lock.json` v2 and v3 integrity, registry, version consistency, install script, and prototype pollution auditing.
- Version upgrade guard for downgrades, major jumps, prerelease transitions, and build metadata substitution.
- Strict, balanced, and CI policy presets.
- Dual ESM and CommonJS package entry points.
- Strict hand-authored TypeScript declarations.
- Command line interface with JSON output and clean exit codes.
- Hardened object graph sanitization for inherited properties, accessors, arrays, cycles, depth, and breadth.
- Hardened credential URL, build metadata, wildcard arity, tarball consistency, and package-lock legacy representation auditing.
