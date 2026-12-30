-- Reusable inventory checks for a directory with an archive, its input
-- digests and the evidence from paired.generate. No project-specific rules.
local base=os.scriptdir()
local archive=import("archive",{rootdir=base})
local paired=import("paired",{rootdir=base})
local json=import("core.base.json")

local function declared(components)
    local result={}
    for _,component in ipairs(components) do
        for _,prop in ipairs(component.properties or {}) do
            local key=prop.name:match("^winlua:evidence:sha256:(.+)$")
            if key then
                assert(not result[key],"Duplicate input evidence: "..key)
                result[key]=prop.value
            end
        end
    end
    return result
end

local function reconcile(expected,actual)
    for key,value in pairs(expected) do
        assert(actual[key]==value,"Input differs from software inventory: "..key)
    end
    for key in pairs(actual) do
        assert(expected[key],"Undeclared input: "..key)
    end
end

function write(manifest,files,dest)
    local digests,lines={},{}
    for key,source in pairs(files) do
        local digest=hash.sha256(source)
        digests[key]=digest
        lines[#lines+1]=digest.."  "..key
    end
    reconcile(declared(manifest.components),digests)
    table.sort(lines)
    assert(not os.exists(dest) and not os.islink(dest),"Refusing to replace inventory")
    io.writefile(dest,table.concat(lines,"\n").."\n",{encoding="binary"})
end

function verify(dir,target,payload)
    assert(target:match("^[A-Za-z0-9_.+%-]+$"),"Invalid target")
    local evidence=path.join(dir,"evidence")
    local artifact=path.join(dir,target..".tar")
    assert(paired.verify(artifact,evidence))
    local function read(name)
        return assert(json.loadfile(path.join(evidence,name..".json")))
    end
    local receipt=read("receipt")
    assert(receipt.target==target,"Wrong inventory target")
    local software,crypto=read("sbom.cdx"),read("cbom.cdx")
    local files,names=archive.verify(artifact,path.join(dir,"runtime-inputs.sha256"),payload)
    reconcile(declared(software.components),files)
    local info={software={},crypto={},edges={},files=files,names=names}
    for _,node in ipairs(software.components) do info.software[node["bom-ref"]]=node end
    for _,node in ipairs(crypto.components) do
        local ref=node["bom-ref"]
        assert(node.type=="cryptographic-asset" or info.software[ref],"Orphan crypto provider")
        info.crypto[ref]=node
    end
    for _,row in ipairs(crypto.dependencies) do
        local edge={}
        for _,child in ipairs(row.dependsOn) do edge[child]=true end
        info.edges[row.ref]=edge
    end
    return info
end
