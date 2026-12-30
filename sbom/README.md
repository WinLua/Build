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

## Paired inventories (local extension)

The source-only pair.lua entry point binds software and cryptographic
inventories to one local artifact. It uses the existing bom.lua generator.
Use Python with jsonschema and referencing (tested with jsonschema 4.26.0).
Set WINLUA_SCHEMA_DIR to a directory with the three JSON files pinned in
[validate_schema.py](validate_schema.py) from the
[CycloneDX 1.6 schema directory](https://github.com/CycloneDX/specification/tree/1.6/schema).
Validation checks their hashes and resolves references offline.

```sh
export WINLUA_SCHEMA_PYTHON=/path/to/python
export WINLUA_SCHEMA_DIR=/path/to/schema
xmake lua sbom/pair.lua generate build/product.bin evidence-01 receipt.json profile.json
xmake lua sbom/pair.lua verify build/product.bin evidence-01
xmake lua sbom/tests/bom.lua
xmake lua sbom/tests/cli.lua build/cli-test-01
xmake lua sbom/tests/cbom.lua
xmake lua sbom/tests/paired.lua build/paired-test-01
```

Use new directories. In addition to the usual receipt fields, provide a
source_revision and build_options. The artifact basename and SHA-256 must
match. Add a crypto object to the reviewed manifest with a coverage string,
a required array of asset references, and an assets array. Each asset needs
a unique ref, name, primitive, provider library reference, usage (configured
or included), and a short evidence statement. TLS is encoded as a protocol.
Use empty arrays only where the coverage statement explains the absence of
identified assets. See [CBOM fixtures](tests/cbom.lua) and the
[standalone consumer](tests/paired.lua).

Use only safe descriptive metadata. Never supply credential material.
Marker checks catch common mistakes and cannot detect every secret.
The verifier replays the recorded manifest and compares the component
graphs and hashes, including the generator and schema validator. Keep the
matching tool revision. These checks establish internal consistency and
do not authenticate the publisher. The paired path uses reviewed manifests
and is independent of the optional catalog and vulnerability commands.

## Reusing the WinLua4 archive and inventory modules

Use WinLua4's XMake for the modules and pass the path to its Lua 5.5.1
executable as `lua`. The worker writes uncompressed USTAR with fixed
permissions, timestamps and ownership. Run the independent sample from
this checkout with a fresh output directory.

```sh
"$WINLUA4/.cache/xmake" lua sbom/tests/inventory.lua build/example-01 \
  "$WINLUA4/build/macosx/arm64/release/lua"
```

A project supplies the reviewed component manifest, source root, receipt
and two maps. The first maps every logical evidence key to a local file.
The second selects which keys to package and maps them to relative file
paths under the source root. An external library or model can appear in
the evidence without being packaged. Each input key must have a matching
`winlua:evidence:sha256:<key>` component property.

```lua
local shared = {rootdir=path.join(os.getenv("WINLUA_BUILD_ROOT"),"sbom")}
local inventory = import("inventory",shared)
local archive = import("archive",shared)
local paired = import("paired",shared)
local payload = {entry="src/main.lua"}
local files = {entry=path.join(root,"src/main.lua")}
local digests = path.join(dir,"runtime-inputs.sha256")
local artifact = path.join(dir,"sample.tar")
inventory.write(manifest,files,digests)
archive.create(lua,root,digests,payload,artifact)
receipt.target,receipt.artifact,receipt.sha256 = "sample","sample.tar",hash.sha256(artifact)
paired.generate(artifact,receipt,manifest,path.join(dir,"evidence"))
local info = inventory.verify(dir,"sample",payload)
assert(info.names["src/main.lua"])
```

Use a new directory. Paths use slash-separated ASCII letters, digits,
dots, underscores, hyphens and plus signs. The builder rejects traversal,
symlinks in payload paths, duplicates and stale hashes. It sorts by
logical key and appends runtime-inputs.sha256. Verification reads the
expected regular files in order, checks headers, checksums, contents
and padding, and compares the embedded and detached inventory digests.
Larger members use temporary scratch storage during hashing. The
returned maps expose software, crypto, edges, files and names for
project-specific assertions. Only the paired schema check needs Python.
See [the fixture](tests/inventory.lua) for a complete example.
