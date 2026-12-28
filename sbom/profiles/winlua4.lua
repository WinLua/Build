local common=import("common")
local pins={
    runtime={x64="924f09b485385c029d2284ce5c688affef91b3306d675c8274e77dab9927a79c",
             arm64="f26dd4a5c8904a0a5ce901dee710105608fcf00827079841d9f442172e4a555e"},
    portable={x64="2dfa40b4cd2760b3fd51e84896d29033763b6057dc90864636a3ffb06535b481",
              arm64="a29fab285d6df07ce5082f143628004a5777f4bf4ae7f99b9b2da1a297370890"},
    SDK={x64="356441089fdc2c8b4aa1b55039bb55d28f7953f2da5fd08eb59b2d311ad9743f",
         arm64="0d20a2b79fb6ab0762800d07bd8ab9821a222b8261e8e796f38864e06aa132c9"}
}
function load(o)
    local mode=assert(o.mode,"mode runtime, portable or SDK required")
    local arch=assert(o.platform,"platform x64 or arm64 required")
    local pin=assert(assert(pins[mode],"unsupported mode")[arch],"unsupported platform")
    local r=common.receipt(o,"winlua4-"..mode,"windows-"..arch,mode)
    assert(r.sha256==pin,"archive digest differs from reviewed WinLua4 snapshot")
    local cs={
        common.component("lua","Lua","5.5.1","MIT","https://github.com/lua/lua"),
        common.component("sol2","sol2","3.5.0","MIT","https://github.com/ThePhD/sol2"),
        common.component("luabridge3","LuaBridge3",nil,"MIT","https://github.com/kunitoki/LuaBridge3"),
        common.component("libcxx","LLVM libc++",nil,nil,"https://github.com/llvm/llvm-project"),
        common.component("libunwind","LLVM libunwind",nil,nil,"https://github.com/llvm/llvm-project")
    }
    cs[1].purl="pkg:github/lua/lua@v5.5.1"
    cs[2].purl="pkg:github/thephd/sol2@v3.5.0"
    if mode=="portable" then
        common.property(cs[1],"source:archive-sha256","1c4b4068d67061f2a2231ad2b5422e77acea1487ea9890f6320af614f4373dce")
        common.property(cs[2],"source:commit","c1f95a773c6f8f4fde8ca3efe872e7286afe4444")
        common.property(cs[3],"source:commit","9825b29a6400fa6bc4b5f02b7628a74a6c01ec90")
    end
    if mode~="runtime" then
        table.insert(cs,common.component("llvm-mingw","LLVM-MinGW",nil,nil,"https://github.com/mstorsjo/llvm-mingw"))
        table.insert(cs,common.component("xmake","XMake",nil,"Apache-2.0","https://github.com/xmake-io/xmake"))
    end
    return r,{name="WinLua 4 "..mode,components=cs,dependencies={},
        coverage="Reviewed, digest-pinned Windows ZIP snapshot. Major bundled components only; compiler runtime and transitive inventory incomplete. Versions for Lua and sol2 are from bundled headers."}
end
