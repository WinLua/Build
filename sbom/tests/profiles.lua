function main()
    local root=path.join(os.scriptdir(),"..")
    local fp=import("profiles.feature_phone",{rootdir=root})
    local win=import("profiles.winlua4",{rootdir=root})
    local lp=import("profiles.luapersist",{rootdir=root})
    local evidence=assert(os.getenv("SBOM_TEST_PHONE_EVIDENCE"))
    local build=assert(os.getenv("SBOM_TEST_PHONE_BUILD"))
    local dist=assert(os.getenv("SBOM_TEST_WINLUA_DIST"))
    local sdk=assert(os.getenv("SBOM_TEST_LP_ROOT"))
    for _,compiler in ipairs({"gcc","clang"}) do
        local r,p=fp.load({compiler=compiler,evidence=evidence,artifact=path.join(build,compiler,"nuttx","nuttx.bin")})
        assert(r.sha256 and #p.components>=5)
        local sqlite
        for _, component in ipairs(p.components) do
            if component["bom-ref"]=="sqlite" then sqlite=component end
        end
        assert(sqlite and sqlite.cpe=="cpe:2.3:a:sqlite:sqlite:3.55.0:*:*:*:*:*:*:*")
    end
    for _,mode in ipairs({"runtime","portable","SDK"}) do
        for _,arch in ipairs({"x64","arm64"}) do
            local r,p=win.load({mode=mode,platform=arch,artifact=path.join(dist,"WinLua4-"..mode.."-"..arch..".zip")})
            assert(r.sha256 and #p.components>=5)
        end
    end
    local manifest=os.getenv("SBOM_TEST_LP_MANIFEST") or path.join(sdk,"build/sdk/sdk.sha256")
    local r,p=lp.load({artifact=manifest,repo=sdk})
    assert(r.sha256 and #p.components==1)
    print("Profile artifact checks passed")
end
