# WinLua Build

Reusable XMake build, test and artifact provenance helpers for WinLua projects. This repository owns build conventions and execution tools. Cloud resources and their state belong in [Infra](https://github.com/WinLua/Infra). Package recipes belong in [Packages](https://github.com/WinLua/Packages). Individual projects retain their build definitions and tests.

## Quick start

Install XMake, a C compiler and the platform's normal build tools. On Ubuntu 24.04, install the distribution's C build tools and obtain XMake using your approved installation method. On macOS use the Xcode command line tools. On Windows use a supported C compiler such as MSVC.

From this checkout run

```sh
xmake wlbuild-check
xmake lua tests/platform.lua
```

The first command configures and builds the C smoke target, runs its XMake test and writes a JSON receipt under `build/receipts/`. Use `xmake f -m debug` before running it to select a debug build. Projects with their own XMake test targets can import the helpers and use `xmake wlbuild-check --target=<target>` after registering the task from this repository in their project.

On Ubuntu the same commands run with the native compiler. This sample needs no cloud credentials and creates no cloud resources. See [architecture and platform support](docs/architecture.md) for the supported target policy and verification status.

## Provenance

The sample's `after_build` hook calls `modules/receipt.lua`. Receipts include the target, normalized platform, mode, SHA-256, UTC build time and source revision when available. CI may supply `GITHUB_SHA` or `CI_COMMIT_SHA`. The revision is marked `unrecorded` when no commit is available. A receipt does not certify a clean working tree or sign an artifact.

The sample is deliberately small. Production pipelines should also record dependency revisions, compiler identity, flags, build image digests and test reports, and sign artifacts when required.
