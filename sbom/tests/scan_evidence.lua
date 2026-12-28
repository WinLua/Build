-- Synthetic scanner only. Pass a new directory for disposable fixtures.
local json=import("core.base.json")
local function fails(fn)
    local completed=false
    try {function() fn(); completed=true end,catch {function() end}}
    assert(not completed,"Expected failure")
end

function main(root)
    assert(root and not os.exists(root),"Pass a new test directory")
    assert(not is_host("windows"),"Synthetic shell scanner fixture requires a POSIX host")
    root=path.absolute(root)
    assert(not root:find("'",1,true),"Fixture path must not contain a single quote")
    os.mkdir(root)
    local function file(name) return path.join(root,name) end
    local cli=path.absolute(path.join(os.scriptdir(),"..","main.lua"))
    local function run(args, opt)
        local command={"lua",cli}
        for _, arg in ipairs(args) do command[#command+1]=arg end
        os.vrunv(os.programfile(),command,opt)
    end
    io.writefile(file("artifact.bin"),"fixture artifact")
    io.writefile(file("db"),"fixture database")
    local receipt={target="test",platform="test",mode="test",artifact="artifact.bin",
        sha256=hash.sha256(file("artifact.bin"))}
    local profile={name="test",coverage="Synthetic only",components={
        {type="library",name="a",version="1",purl="pkg:generic/a@1",["bom-ref"]="a"},
        {type="library",name="b",version="2",purl="pkg:generic/b@2",["bom-ref"]="b"},
        {type="library",name="unknown",["bom-ref"]="unknown"}}}
    assert(json.savefile(file("receipt.json"),receipt))
    assert(json.savefile(file("manifest.json"),profile))
    assert(json.savefile(file("db-status.json"),{valid=true,built="2026-12-28T00:00:00Z",
        path=file("db"),schemaVersion="test"}))
    assert(json.savefile(file("report.json"),{descriptor={name="grype"},ignoredMatches=json.mark_as_array({}),matches={
        {artifact={id="scanner-a",purl="pkg:generic/a@1",version="1"},vulnerability={id="TEST-1",severity="High"}},
        {artifact={id="scanner-other",name="unknown"},vulnerability={id="TEST-2",severity="Low"}}}}))
    assert(json.savefile(file("catalog.json"),{bomFormat="CycloneDX",specVersion="1.6",components=json.mark_as_array({})}))
    local fake=[=[#!/bin/sh
root='ROOT_PLACEHOLDER'
if [ "$1" = version ]; then echo 'synthetic tool 1'; exit 0; fi
for arg in "$@"; do
    case "$arg" in
        db) cat "$root/db-status.json"; exit 0 ;;
        --file) shift; cp "$root/report.json" "$1"; exit $? ;;
        cyclonedx-json@1.6=*)
            if [ -f "$root/mutate" ]; then echo changed >> "$root/artifact.bin"; fi
            cp "$root/catalog.json" "${arg#*=}"; exit $? ;;
    esac
    shift
done
exit 1
]=]
    io.writefile(file("fake-tool"),(fake:gsub("ROOT_PLACEHOLDER",function() return root end)))
    os.vrunv("chmod",{"+x",file("fake-tool")})
    local generate={"generate","--artifact",file("artifact.bin"),"--receipt",file("receipt.json"),
        "--manifest",file("manifest.json"),"--source-revision","abc","--linked-evidence",file("db"),"--out",file("out")}
    run(generate)
    local evidence=assert(json.loadfile(path.join(file("out"),"sbom-evidence.json")))
    assert(evidence.inputs.artifact.sha256==receipt.sha256 and evidence.inputs.linked_evidence.sha256==hash.sha256(file("db")))
    assert(json.loadfile(path.join(file("out"),"receipt.json")).source_revision=="abc")
    local sbom=path.join(file("out"),"artifact.cdx.json")
    local function scan(out)
        run({"scan","--sbom",sbom,"--out",file(out),"--grype",file("fake-tool"),"--fail-on","high"})
    end
    fails(function() scan("scan") end) -- High severity still blocks.
    local status=assert(json.loadfile(path.join(file("scan"),"scan-evidence.json")))
    assert(status.status=="policy-blocked" and status.matches==2 and status.grype.sha256)
    local components=assert(json.loadfile(path.join(file("scan"),"component-scan-evidence.json")))
    assert(components.components[1].status=="matched")
    assert(components.components[2].status=="no-match-returned")
    assert(components.components[3].status=="unidentified" and #components.unassigned_matches==1)
    run({"scan","--sbom",sbom,"--out",file("no-gate"),"--grype",file("fake-tool")})
    assert(json.loadfile(path.join(file("no-gate"),"scan-evidence.json")).status=="complete")
    assert(json.savefile(file("report.json"),{descriptor={name="grype"},matches={}})) -- Object, not array.
    fails(function() scan("bad-shape") end)
    assert(json.loadfile(path.join(file("bad-shape"),"scan-evidence.json")).status=="scanner-error")
    assert(json.savefile(file("report.json"),{descriptor={name="grype"},matches=json.mark_as_array({}),
        ignoredMatches={{vulnerability={id="SUPPRESSED"}}}}))
    fails(function() scan("suppressed") end)
    local env={envs={GRYPE_ONLY_FIXED="true"}}
    fails(function()
        run({"scan","--sbom",sbom,"--out",file("inherited"),"--grype",file("fake-tool")},env)
    end)
    assert(json.savefile(file("receipt.json"),{target="test",platform="test",mode="test",artifact="artifact.bin",
        sha256=receipt.sha256,source_revision="different"}))
    fails(function()
        run({"generate","--artifact",file("artifact.bin"),"--receipt",file("receipt.json"),
            "--manifest",file("manifest.json"),"--source-revision","abc","--out",file("conflict")})
    end)
    io.writefile(file("mutate"),"yes")
    fails(function()
        run({"generate","--artifact",file("artifact.bin"),"--receipt",file("receipt.json"),
            "--manifest",file("manifest.json"),"--catalog-source",file("artifact.bin"),
            "--syft",file("fake-tool"),"--out",file("changed")})
    end)
    assert(not os.isfile(path.join(file("changed"),"artifact.cdx.json")))
    print("PASS synthetic scan evidence, policy, input mutation and malformed reports")
end
