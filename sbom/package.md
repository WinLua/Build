# Packaging winlua.sbom

The optional Xrepo package installs the SBOM sources and a `winlua-sbom`
launcher. XMake must be on PATH. Install scanner programs separately when
using the optional catalog and scan commands.

```sh
xrepo add-repo winlua https://github.com/WinLua/Packages.git
xrepo install -y 'winlua.sbom 0.2.1'
xrepo env -b 'winlua.sbom 0.2.1' winlua-sbom help
```

For a release, archive the reviewed Build revision's `sbom/` directory with
the versioned prefix, attach the archive and SHA-256 to the Build release,
and update the corresponding URL and digest in WinLua Packages. Validate a
clean install and run the installed command against fixture evidence before
publishing the recipe.
