-- Exercise the shared API without importing any application modules.
local root=path.join(os.scriptdir(),"..")
local archive=import("archive",{rootdir=root})
local inventory=import("inventory",{rootdir=root})
local paired=import("paired",{rootdir=root})
local json=import("core.base.json")

local function rejects(fn,expected)
    local message
    try {fn,catch {function(err) message=tostring(err) end}}
    assert(message and message:find(expected,1,true),"Expected "..expected..", got "..tostring(message))
end

function main(dir,lua)
    assert(dir and lua and not os.exists(dir),"Pass a new directory and a WinLua4 Lua executable")
    dir=path.absolute(dir)
    os.mkdir(dir)
    local nested="assets/"..string.rep("x",90).."/data.bin"
    local payload={text="hello.txt",binary=nested,empty="empty.bin"}
    local sources={}
    for key,name in pairs(payload) do sources[key]=path.join(dir,name) end
    os.mkdir(path.directory(sources.binary))
    io.writefile(sources.text,"hello\n")
    io.writefile(sources.empty,"")
    io.writefile(sources.binary,string.rep("\0\255\r\n",16385),{encoding="binary"})
    local props={}
    for name,file in pairs(sources) do
        props[#props+1]={name="winlua:evidence:sha256:"..name,value=hash.sha256(file)}
    end
    local manifest={name="sample",coverage="Synthetic standalone inventory fixture",
        components={{type="application",name="sample",["bom-ref"]="app:demo",properties=props}},
        crypto={coverage="Fixture contains no cryptographic assets.",
            required=json.mark_as_array({}),assets=json.mark_as_array({})}}
    local digest=path.join(dir,"runtime-inputs.sha256")
    local file=path.join(dir,"example.tar")
    inventory.write(manifest,sources,digest)
    archive.create(lua,dir,digest,payload,file)
    local original=hash.sha256(file)
    local receipt={target="example",platform="source",mode="test",source_revision="fixture",
        build_options="regular files only",artifact="example.tar",sha256=original}
    paired.generate(file,receipt,manifest,path.join(dir,"evidence"))
    local info=inventory.verify(dir,"example",payload)
    assert(info.names[nested] and info.software["app:demo"] and info.names["empty.bin"])
    local second=path.join(dir,"again.tar")
    archive.create(lua,dir,digest,payload,second)
    assert(hash.sha256(second)==original)
    rejects(function() archive.create(lua,dir,digest,payload,file) end,"Refusing to replace")
    local bad=path.join(dir,"bad.tar")
    local function broken(mapping,reason)
        rejects(function() archive.create(lua,dir,digest,mapping,bad) end,reason)
        assert(not os.exists(bad))
    end
    broken({text="../hello.txt"},"Invalid path segment")
    broken({text="/hello.txt"},"Invalid inventory path")
    broken({text="hello.txt",binary="hello.txt"},"Duplicate or reserved")
    broken({text="runtime-inputs.sha256"},"Duplicate or reserved")
    if not is_host("windows") then
        os.vrunv("ln",{"-s","hello.txt",path.join(dir,"link.txt")})
        broken({text="link.txt"},"Symlink")
        os.vrunv("ln",{"-s","assets",path.join(dir,"alias")})
        broken({binary="alias/"..nested:sub(8)},"Symlink")
    end
    local bytes=io.readfile(file,{encoding="binary"})
    local function corrupt(data,reason)
        io.writefile(bad,data,{encoding="binary"})
        rejects(function() archive.verify(bad,digest,payload) end,reason)
    end
    corrupt(bytes:sub(1,512).."X"..bytes:sub(514),"Payload digest mismatch")
    corrupt(bytes:sub(1,148).."9"..bytes:sub(150),"Bad USTAR checksum")
    corrupt(bytes:sub(1,156).."2"..bytes:sub(158),"Expected a USTAR regular file")
    corrupt(bytes:sub(1,-2),"Invalid USTAR end")
    corrupt(bytes.."x","Invalid USTAR end")
    local inputs=io.readfile(digest,{encoding="binary"})
    io.writefile(digest,inputs..inputs)
    rejects(function() archive.verify(file,digest,payload) end,"duplicate inventory entry")
    io.writefile(digest,inputs..string.rep("a",64).."  extra\n")
    rejects(function() archive.verify(file,digest,payload) end,"Payload digest mismatch: runtime-inputs.sha256")
    io.writefile(digest,inputs)
    io.writefile(sources.text,"different\n")
    rejects(function() archive.create(lua,dir,digest,payload,path.join(dir,"stale.tar")) end,"Input changed")
    assert(hash.sha256(file)==original)
    print("Independent archive sample, deterministic output, binary and empty files, path safety and tamper checks passed")
end
