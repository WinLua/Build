# Artifact profiles

Each adapter exports `load(options)`, returning a receipt and a CycloneDX-oriented
profile. These adapters cover specific reviewed artifacts, and fail when their
required evidence does not match. The inventories are incomplete by design.
No build date or source revision is inferred from file timestamps.

## Feature Phone U5 reference

Pass the actual retained `nuttx.bin`, the matching evidence directory and
`gcc` or `clang`. The adapter pins both binary and link-map digests and checks
the recorded NuttX and Apps revisions. The inventory covers major linked
components. The pins describe the retained reference build, not arbitrary
current builds. The SQLite CPE combines the NVD product alias with the version
from the linked amalgamation. Scanner matches against this CPE still require
build-configuration review, especially for optional SQLite extensions.

```sh
xmake lua /path/to/Build/sbom/main.lua generate --profile feature_phone \
  --compiler gcc --evidence /path/to/evidence/runs/u5-handset-cfgW09rO \
  --artifact /path/to/build/ce-full-u5/u5-handset-cfgW09rO/gcc/nuttx/nuttx.bin \
  --out /path/to/new-output
```

## WinLua 4

Supply `--mode runtime|portable|SDK` and `--platform x64|arm64` with the
matching reviewed Windows ZIP. Digests correspond to the retained ZIP sidecars.
The component list covers major components and does not certify all bundled
runtime libraries. New releases require reviewed pins.

```sh
xmake lua /path/to/Build/sbom/main.lua generate --profile winlua4 \
  --mode portable --platform x64 \
  --artifact /path/to/dist/WinLua4-portable-x64.zip --out /path/to/new-output
```

## LuaPersist SDK

Supply the SDK SHA-256 manifest and source root. Every listed file is checked.
The artifact digest identifies the manifest itself, and the resulting inventory
covers those source inputs. A stale manifest fails verification. A rockspec
named `lua-persist-scm-1.rockspec` identifies the SCM rockspec version when present.
Native linked dependencies require a separate build inventory.

```sh
xmake lua /path/to/Build/sbom/main.lua generate --profile luapersist \
  --artifact /path/to/lua-persist/build/sdk/sdk.sha256 \
  --repo /path/to/lua-persist --out /path/to/new-output
```

Run the self-contained fixture with `xmake lua sbom/tests/profile_fixture.lua`
from the Build directory. The integration test `sbom/tests/profiles.lua`
accepts the `SBOM_TEST_PHONE_EVIDENCE`, `SBOM_TEST_PHONE_BUILD`,
`SBOM_TEST_WINLUA_DIST` and `SBOM_TEST_LP_ROOT` environment variables and
checks the retained artifacts. Set `SBOM_TEST_LP_MANIFEST` for a checkout
with a nondefault SDK manifest path. The SDK manifest and source files must
match.
