-- WinLua4 XMake adapter for deterministic, regular-file-only local packages.
local bytes=import("core.base.bytes")
local writer=path.join(os.scriptdir(),"ustar.lua")
local inventory_name="runtime-inputs.sha256"

local function safe(name)
    assert(type(name)=="string" and name:match("^[A-Za-z0-9_+./%-]+$")
        and not name:match("^/") and not name:match("/$") and not name:find("//",1,true),
        "Invalid inventory path")
    for part in name:gmatch("[^/]+") do
        assert(part~="." and part~="..","Invalid path segment")
    end
    return name
end

local function read_inputs(file)
    local data=assert(io.readfile(file,{encoding="binary"}))
    local files={}
    assert(#data>0 and data:sub(-1)=="\n","Expected newline-terminated inventory")
    for line in data:gmatch("([^\n]*)\n") do
        local digest,name=line:match("^([0-9a-f]+)  (.+)$")
        assert(digest and #digest==64 and not files[safe(name)],"Invalid or duplicate inventory entry")
        files[name]=digest
    end
    return files,data
end

local function ordered(files,payload)
    local keys,seen={},{[inventory_name]=true}
    for key,name in pairs(payload) do
        assert(files[key],"Missing digest for "..key)
        assert(not seen[safe(name)],"Duplicate or reserved archive path")
        seen[name]=true
        keys[#keys+1]=key
    end
    table.sort(keys)
    return keys
end

local function padded(s)
    local value=s:match("^[^%z]*")
    assert(s==value..string.rep("\0",#s-#value),"Invalid USTAR padding")
    return value
end

-- XMake hashes a file or a byte buffer. Bound RAM use for larger members by
-- streaming them through an anonymous scratch path, never an archive path.
local function digest_member(f,size)
    if size==0 then
        -- The XMake byte-buffer interface rejects zero-length buffers.
        return "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    end
    if size<=65536 then
        local data=assert(f:read(size),"Missing archive data")
        assert(#data==size,"Short archive member")
        return hash.sha256(bytes(data))
    end
    local scratch=os.tmpfile()
    local out=assert(io.open(scratch,"wb"))
    local digest
    try {function()
        local left=size
        while left>0 do
            local part=assert(f:read(math.min(left,65536)),"Short archive member")
            assert(#part>0,"Short archive member")
            out:write(part)
            left=left-#part
        end
        out:close()
        out=nil
        assert(os.filesize(scratch)==size,"Short temporary write")
        digest=hash.sha256(scratch)
    end, finally {function(ok,err)
        if out then out:close() end
        os.rm(scratch)
        if not ok then raise(err) end
    end}}
    return digest
end

-- Verify the specific USTAR dialect emitted here. Never extract untrusted paths.
local function member(f,expected,digest)
    local h=assert(f:read(512),"Truncated USTAR header")
    assert(#h==512 and h:sub(157,157)=="0" and h:sub(258,265)=="ustar\00000",
        "Expected a USTAR regular file")
    local name,prefix=padded(h:sub(1,100)),padded(h:sub(346,500))
    if prefix~="" then name=prefix.."/"..name end
    assert(name==expected,"Unexpected archive member, expected "..expected)
    local sum=0
    for i=1,512 do
        sum=sum+((i>=149 and i<=156) and 32 or h:byte(i))
    end
    assert(h:sub(149,156)==string.format("%06o",sum).."\0 ","Bad USTAR checksum")
    local length=h:sub(125,135)
    assert(length:match("^[0-7]+$") and h:byte(136)==0,"Invalid USTAR size")
    local size=tonumber(length,8)
    assert(digest_member(f,size)==digest,"Payload digest mismatch: "..expected)
    local pad=-size%512
    if pad>0 then assert(f:read(pad)==string.rep("\0",pad),"Invalid archive padding") end
    return 512+size+pad
end

function verify(file,digests,payload)
    local files,raw=read_inputs(digests)
    local keys=ordered(files,payload)
    local f=assert(io.open(file,"rb"))
    local names={[inventory_name]=true}
    try {function()
        local used=0
        for _,key in ipairs(keys) do
            local name=payload[key]
            used=used+member(f,name,files[key])
            names[name]=true
        end
        local n=member(f,inventory_name,hash.sha256(bytes(raw)))
        local tail=1024+(-(used+n+1024)%10240)
        assert(f:read(tail)==string.rep("\0",tail) and not f:read(1),"Invalid USTAR end records")
    end, finally {function(ok,err) f:close(); if not ok then raise(err) end end}}
    return files,names
end

function create(lua,root,digests,payload,out)
    assert(lua and os.isdir(root),"Supply a WinLua4 Lua executable and source directory")
    assert(not os.exists(out) and not os.islink(out),"Refusing to replace archive")
    local files=read_inputs(digests)
    local stage=out.."."..hash.uuid4()..".partial"
    local args={"-E",writer,stage,root,digests}
    for _,key in ipairs(ordered(files,payload)) do
        local name=payload[key]
        local source=root
        for part in name:gmatch("[^/]+") do
            source=path.join(source,part)
            assert(not os.islink(source),"Symlink in archive payload: "..name)
        end
        assert(os.isfile(source),"Missing file: "..name)
        assert(hash.sha256(source)==files[key],"Input changed before packaging: "..name)
        args[#args+1]=name
    end
    try {function()
        os.vrunv(lua,args)
        verify(stage,digests,payload)
        assert(not os.exists(out) and not os.islink(out),"Archive already exists")
        if is_host("windows") then
            os.mv(stage,out)
        else
            -- A same-directory hard link publishes atomically without overwriting.
            os.vrunv("ln",{path.absolute(stage),path.absolute(out)})
        end
    end, finally {function(ok,err)
        if os.isfile(stage) then os.rm(stage) end
        if not ok then raise(err) end
    end}}
end
