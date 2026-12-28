# WinLua SBOM

`winlua.sbom` is an optional build and release tool. Lua orchestrates the
pipeline through XMake's argument-vector process runner and hashing/JSON
libraries. Syft catalogs explicitly selected local directories or files.
Grype scans the generated CycloneDX 1.6 document against an existing local
database. CycloneDX CLI can validate against the schema. The scanners and
validator are separate versioned executables.

## Use from source or Xrepo

```sh
xmake lua sbom/main.lua help
xmake lua sbom/main.lua run --artifact build/product.bin \
  --receipt build/receipts/product.json --manifest release/sbom-components.json \
  --out evidence/product --validator cyclonedx-cli --fail-on high
```

The same command works with `winlua-sbom` after activating the Xrepo package
environment. The bundled `xmake wlbuild-sbom` task takes the same receipt,
artifact and manifest flags. Add `--scan` to run Grype. See the
[packaging guide](package.md) for a local source install and the release archive.

Keep each project's manifest beside its build configuration. It contains
`name`, optional `version`, `components`, optional `dependencies` and a
`coverage` declaration. Component and dependency entries use CycloneDX
fields. Give each component a stable `bom-ref`. Use only evidence-backed
versions, licenses, PURLs and CPEs. The artifact must match its receipt's
SHA-256. The [artifact profiles](profiles/README.md) demonstrate a statically
linked handset binary, a Windows distribution ZIP and a Lua SDK manifest.

For a local staged tree, `--catalog-source PATH` can add Syft's inventory to
the manifest. The run fingerprints the catalog inputs and marks sources
distinct from the build artifact as supplemental. A duplicate reference
is reported for review. Supply explicit
component evidence for static, vendored or opaque software. Scanner package
discovery alone has incomplete coverage for native firmware and archives.

## Evidence and policy

Each run uses its own output directory. Keep `artifact.cdx.json`, the copied
receipt, `sbom-evidence.json`, the scan configuration, the raw Grype JSON and `scan-evidence.json`
together with `component-scan-evidence.json`. The evidence records input and
SBOM digests, validation level, tool versions and available executable hashes,
database build and digest, and scan status. Use `--linked-evidence FILE` to
retain a digest of a companion build record. Use `--source-revision` to supply
a revision missing from the receipt. The component report distinguishes exact
identifier matches, no match returned, components without versioned identifiers,
and matches that could not be assigned to a unique component. With
`--validator`, the CycloneDX CLI must accept the document before scanning.
The internal validator checks
shape, hashes and dependency references on every run.

The scan sets its own Grype configuration and rejects reported suppressions.
It also rejects inherited Grype and Syft settings that may change scan results.
It disables database auto-update and Grype external sources, requires
a cached database and enforces a maximum database age of five days. A missing,
invalid or stale database fails the scan. Use `--db-cache` for an isolated
database snapshot. Pin the scanner and validator versions in the consuming
CI environment. The scanner records its exact report and separates a tool
failure from a severity block. `--fail-on` blocks matches at or above the
given threshold, including matches with unknown severity. An empty match
list describes the configured database and available identities for that
artifact. Coverage stays explicit in the BOM and scan evidence.

## Upstream advisory review

Some native components lack dependable scanner coverage. Bind a curated
advisory ledger to the exact SBOM alongside the scanner evidence.

```sh
xmake lua sbom/main.lua review --sbom evidence/product/artifact.cdx.json \
  --advisories release/upstream-review.json --out evidence/product-review
```

The ledger contains `sbom_sha256`, `reviewed_at_utc` (UTC, ISO 8601),
`coverage` and an array of `assessments`. Each assessment includes
`component_ref`, its SBOM `version` and `source_revision` when available,
an advisory `id`, the direct HTTPS `source_url`, a `rationale` and a
`disposition` of `affected-version`, `affected-configuration`,
`not-affected` or `needs-review`. The command validates component identity
and records the ledger digest. Assessments reflect supplied reviewer evidence.
They are independent of Grype's severity policy.

## Development checks

```sh
xmake lua sbom/tests/bom.lua
xmake lua sbom/tests/profile_fixture.lua
xmake lua sbom/tests/cli.lua /path/to/new-test-directory
xmake lua sbom/tests/advisories.lua /path/to/new-review-test-directory
xmake lua sbom/tests/scan_evidence.lua /path/to/new-scan-test-directory
```

The CLI test uses a synthetic artifact and deliberately unavailable scanner.
Tool interoperability checks use local artifacts, a pinned official schema
validator and a cached Grype database. Native Windows and Linux package
execution remain platform acceptance tasks.
