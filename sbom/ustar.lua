-- Internal WinLua4 worker for archive.lua. The caller supplies a fresh staging
-- file, validates source paths and checks every payload digest before publication.
local stage, root, inventory = ...
assert(_VERSION == "Lua 5.5" and inventory, "Expected WinLua4 Lua 5.5 and archive arguments")
local function zeros(n) return string.rep("\0",n) end

local function field(s,n)
    assert(#s<=n,"USTAR field overflow")
    return s..zeros(n-#s)
end

local function header(name,size)
    local prefix=""
    if #name>100 then
        local split
        for i=math.min(156,#name),2,-1 do
            if name:sub(i,i)=="/" and #name-i<=100 then split=i; break end
        end
        assert(split,"Name does not fit USTAR")
        prefix,name=name:sub(1,split-1),name:sub(split+1)
    end
    assert(size<=0x1ffffffff,"File too large for USTAR")
    local first=field(name,100).."0000644\0".."0000000\0".."0000000\0"
        ..string.format("%011o",size).."\0".."00000000000\0"
    local last="0"..zeros(100).."ustar\0".."00"..zeros(80)..field(prefix,155)..zeros(12)
    local block=first.."        "..last
    assert(#block==512)
    local sum=0
    for i=1,#block do sum=sum+block:byte(i) end
    return first..string.format("%06o",sum).."\0 "..last
end

local out <close> = assert(io.open(stage,"wb"))
local function add(name,source)
    local input <close> = assert(io.open(source,"rb"))
    local size=assert(input:seek("end"))
    assert(input:seek("set",0))
    assert(out:write(header(name,size)))
    local left=size
    while left>0 do
        local part=assert(input:read(math.min(left,65536)),"Input truncated")
        assert(out:write(part))
        left=left-#part
    end
    assert(not input:read(1),"Input grew while packaging")
    assert(out:write(zeros(-size%512)))
end

for i=4,#arg do add(arg[i],root.."/"..arg[i]) end
add("runtime-inputs.sha256",inventory)
local used=assert(out:seek())+1024
assert(out:write(zeros(1024+(-used%10240))))
assert(out:flush())
