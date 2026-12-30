local root = path.join(os.scriptdir(),"..")
local pair = import("paired",{rootdir=root})
local json = import("core.base.json")
local function fails(action)
    local failed=false
    try {action,catch {function() failed=true end}}
    assert(failed,"Expected failure")
end

function main(out)
    assert(out and not os.exists(out),"Pass a new working directory")
    os.mkdir(out)
    local file=path.join(root,"bom.lua")
    local receipt={target="winlua.sbom",platform="source",mode="tool",
        artifact="bom.lua",sha256=hash.sha256(file),build_options="Lua source, no bundled runtime",
        source_revision="sha256:"..hash.sha256(file)}
    local profile={name="WinLua.Build SBOM generator",coverage="One source file and its host dependency",
        components={{type="application",name="XMake",["bom-ref"]="tool:xmake"}},
        crypto={coverage="No cryptographic operations identified inside the reviewed BOM builder itself.",
            required=json.mark_as_array({}), assets=json.mark_as_array({})}}
    local dest=path.join(out,"valid")
    pair.generate(file,receipt,profile,dest)
    assert(pair.verify(file,dest))
    local bad=path.join(out,"bad")
    profile.coverage="WINLUA_TEST_SECRET"
    fails(function() pair.generate(file,receipt,profile,bad) end)
    profile.coverage="Synthetic negative inventory"
    receipt.token="synthetic"
    fails(function() pair.generate(file,receipt,profile,bad) end)
    receipt.token=nil
    receipt.sha256=string.rep("b",64)
    fails(function() pair.generate(file,receipt,profile,bad) end)
    assert(not os.exists(bad))
    local sb=path.join(dest,"sbom.cdx.json")
    local old=io.readfile(sb)
    io.writefile(sb,old.." ")
    fails(function() pair.verify(file,dest) end)
    io.writefile(sb,old)
    assert(pair.verify(file,dest))
    print("Second consumer, receipt mismatch, secret and post-generation changes passed")
end
