local json = import("core.base.json")

local function fails(fn)
    local completed=false
    try {function() fn(); completed=true end,catch {function() end}}
    assert(not completed,"Expected failure")
end

function main(root)
    assert(root and not os.exists(root),"Pass a new directory for disposable test data")
    root=path.absolute(root)
    os.mkdir(root)
    local file=path.join(root,"artifact.bin")
    local receipt=path.join(root,"receipt.json")
    local manifest=path.join(root,"manifest.json")
    local cli=path.absolute(path.join(os.scriptdir(),"..","main.lua"))
    local out=path.join(root,"inventory")
    io.writefile(file,"winlua.sbom CLI test\n")
    local build={target="fixture",platform="macos-arm64",mode="test",
        artifact="artifact.bin",sha256=hash.sha256(file)}
    assert(json.savefile(receipt,build))
    assert(json.savefile(manifest,{name="fixture",components={{type="library",name="sample",["bom-ref"]="fixture:sample"}},
        coverage="Synthetic bounded test inventory"}))
    local function generate(dest)
        os.vrunv(os.programfile(),{"lua",cli,"generate","--artifact",file,"--receipt",receipt,
            "--manifest",manifest,"--out",dest})
    end
    generate(out)
    local generated=path.join(out,"artifact.cdx.json")
    os.vrunv(os.programfile(),{"lua",cli,"validate","--sbom",generated})
    local evidence=assert(json.loadfile(path.join(out,"sbom-evidence.json")))
    assert(evidence.artifact_sha256==build.sha256 and evidence.sbom_sha256==hash.sha256(generated))
    fails(function() generate(out) end)
    io.writefile(file,"different artifact bytes\n")
    local changed=path.join(root,"mismatched")
    fails(function() generate(changed) end)
    assert(not os.isfile(path.join(changed,"artifact.cdx.json")))
    local scan=path.join(root,"bad-scan")
    fails(function()
        os.vrunv(os.programfile(),{"lua",cli,"scan","--sbom",generated,"--out",scan,
            "--grype",path.join(root,"nonexistent-grype")})
    end)
    local status=assert(json.loadfile(path.join(scan,"scan-evidence.json")))
    assert(status.status=="scanner-error" and status.matches==nil)
    print("PASS SBOM CLI evidence, input integrity, overwrite refusal and scan failure semantics")
end
