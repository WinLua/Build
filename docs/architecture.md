# Build architecture

## Boundaries

- **Infra** manages cloud resources, connectivity, state and deployment orchestration.
- **Build** supplies reusable XMake tasks, test conventions, platform identifiers and artifact receipts.
- **Packages** supplies Xrepo recipes and dependency version pins.
- **Projects** own their source, target definitions, tests and deployment requirements.

XMake controls build configuration, compilation and tests. Xrepo resolves dependencies for those builds. A project can use either the public Xrepo registry or the WinLua package repository. The Build sample has no external package dependencies.

## Platform policy

| Target | XMake platform and architecture | Verification |
| --- | --- | --- |
| Linux x64 | linux / x86_64 | Ubuntu 24.04 x64 VM passed (QEMU emulation) |
| Linux ARM64 | linux / arm64 | Ubuntu 24.04 ARM64 VM passed |
| Windows x64 | windows / x86_64 | Native runner needed |
| Windows ARM64 | windows / arm64 | Native runner needed |
| macOS Apple Silicon | macosx / arm64 | Native sample build and test passed |

The platform helper accepts x64, amd64 and aarch64 aliases. Intel macOS and 32-bit architectures are outside this policy. Native execution on each target is needed to verify support. Cross-compilation alone cannot establish runtime compatibility.

## Reuse

Import `modules/platform.lua` with XMake's `import` and a root directory pointing at this checkout. Call `identify(platform, architecture)` to obtain the canonical target identifier or nil for an unsupported pair. The helper accepts XMake platform names.

Call `modules/receipt.lua` from an XMake target's `after_build` hook with the target and an artifact name. It hashes the built target and writes a receipt beneath the consuming project's build directory. The target platform must be supported.

The `wlbuild-check` task builds a selected XMake target and runs tests matching that target. Projects using it must register the task in their XMake project and define XMake tests for that target. The included root project demonstrates both.

## Deployment integration

A controller may build or test locally on any supported host. Deploying to Ubuntu is handled by Infra. Build artifacts can be passed to Infra through a versioned artifact location with their receipts. Keep OpenTofu state, cloud credentials and private SSH keys outside build outputs and source control.

## Verification

Run `xmake lua tests/platform.lua` to verify identifier normalization and rejection of unsupported architectures. Run `xmake wlbuild-check` on each native host to exercise the C compiler, test runner and receipt writer. Use an isolated XMake configuration in CI, and retain test results and receipts with the build artifact.

The [ARM64](receipts/linux-arm64.json) and [x64](receipts/linux-x64.json) receipts came from successful Ubuntu 24.04 smoke jobs against the same pinned source. The x64 guest used CPU emulation. These are functional results only.
