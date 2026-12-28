local common=import("common")
function load(o)
    local artifact=assert(o.artifact,"SDK SHA-256 manifest required")
    local repo=assert(o.repo,"SDK source root required")
    assert(not o.variant or o.variant:match("^[%w_.-]+$"), "Invalid SDK variant")
    local mode=o.variant and ("sdk-"..o.variant) or "sdk"
    local r=common.receipt(o,"luapersist-sdk",o.platform or "source",mode)
    local entries={}
    local count=0
    local version
    for line in io.readfile(artifact):gmatch("[^\r\n]+") do
        local digest,relative=line:match("^(%x+)  (.+)$")
        assert(digest and #digest==64 and relative, "invalid SDK manifest line")
        assert(not relative:match("^[/\\]") and not relative:match("^%a:") and
            not relative:find("..",1,true) and not relative:find("\\",1,true), "unsafe SDK manifest path")
        assert(not entries[relative],"duplicate SDK manifest path")
        entries[relative]=true
        local file=path.join(repo,relative)
        assert(os.isfile(file) and hash.sha256(file)==digest:lower(),"SDK input mismatch: "..relative)
        count=count+1
        if relative=="lua-persist-scm-1.rockspec" then version="scm-1" end
    end
    assert(count>0,"empty SDK manifest")
    local c=common.component("luapersist","LuaPersist",version,"BSD-3-Clause","https://github.com/RussellHaley/lua-persist")
    common.property(c,"evidence:manifest-sha256",r.sha256)
    common.property(c,"evidence:verified-files",tostring(count))
    return r,{name="LuaPersist SDK source inventory",version=version,components={c},dependencies={},
        coverage="All files listed in the supplied SDK SHA-256 manifest verified against the source root. Native linked dependencies and build outputs are outside this source inventory."}
end
