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

## Software inventory

`xmake wlbuild-sbom` ties a CycloneDX SBOM to an existing build receipt and
artifact. A project-owned manifest supplies the component inventory and its
coverage. `--scan` adds a Grype report from an existing local database.
The optional `winlua.sbom` Xrepo package exposes the same commands outside
this checkout. [Usage and release evidence](sbom/README.md)

## Remote acceptance

With [Infra](https://github.com/WinLua/Infra) and Build checked out side by side, run the following from Infra after bootstrapping an Ubuntu host named lab.

```sh
lua infra.lua run lab ../Build/tests/ubuntu.lua
```

The Lua job performs an anonymous checkout of the pinned smoke-project revision on the worker, tests the platform mapping and C target, prints the receipt and removes its temporary checkout. The test does not retain a build artifact or require GitHub authentication. Update its revision deliberately when testing a different build definition.

## Xrepo

After registering the WinLua package repository, install `winlua.build` and
activate its package environment. Run `winlua-build TARGET` in a project with
XMake tests. The package exposes its reusable Lua modules through
`WINLUA_BUILD_ROOT`. Consumer projects can import `modules.receipt` and
`modules.platform` from that directory.

Projects can also import `modules.source` from this checkout to prepare a
pinned tar.gz source tree and `modules.stage` to copy a file manifest into a
test kit. The source helper verifies SHA-256 before extraction and records the
digest in the prepared tree. The staging helper checks that all inputs exist
before copying.
