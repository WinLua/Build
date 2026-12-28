local common = import("common")
local pins = {
    gcc={binary="62b057555b14affb4809947ce906c5e54eb7f324e275d7765218da82fe206d89",
         map="23244985588a99012b09d11701a9433786d99239e9a4754246acd8c8a817b2ef"},
    clang={binary="c90067cbfb2768232b963ca18ff4667e8d47a71109ec74e6a8fc83935d771042",
           map="537bdfec61a69745b4ca5bd78e3bd411e1ac21644072a3db4926cd0faf8d51ac"}
}
function load(o)
    local compiler=assert(o.compiler, "compiler gcc or clang required")
    local pin=assert(pins[compiler], "unsupported compiler")
    local evidence=assert(o.evidence, "retained reference evidence directory required")
    local r=common.receipt(o, "feature-phone-u5a5", "stm32u5a5-cortex-m33", "reference-"..compiler)
    assert(r.sha256==pin.binary, "artifact is not the pinned U5 reference binary")
    local map=path.join(evidence,compiler.."-link.map")
    assert(os.isfile(map) and hash.sha256(map)==pin.map, "reference link map digest mismatch")
    local revs=io.readfile(path.join(evidence,"revisions.txt"))
    assert(revs:find("4268617f28ad0ed7e900a081ea1b33c9347458b3",1,true) and
           revs:find("3c772ea35b9245972e18999828f7b533e6fc57cc",1,true), "reference revisions mismatch")
    local cs={
        common.component("nuttx","Apache NuttX","13.1.1","Apache-2.0","https://github.com/apache/nuttx"),
        common.component("nuttx-apps","NuttX Apps","13.1.1","Apache-2.0","https://github.com/apache/nuttx-apps"),
        common.component("lua","Lua","5.4.8","MIT","https://github.com/lua/lua"),
        common.component("lvgl","LVGL","9.2.2","MIT","https://github.com/lvgl/lvgl"),
        common.component("sqlite","SQLite","3.55.0"),
        common.component("luapersist","LuaPersist",nil,"BSD-3-Clause","https://github.com/RussellHaley/lua-persist"),
        common.component("mbedtls","Mbed TLS","3.6.8","Apache-2.0","https://github.com/Mbed-TLS/mbedtls"),
        common.component("lz4","LZ4","1.12.0","BSD-2-Clause","https://github.com/lz4/lz4"),
        common.component("minimp3","minimp3",nil,"CC0-1.0","https://github.com/lieff/minimp3")
    }
    common.property(cs[1],"source:commit","4268617f28ad0ed7e900a081ea1b33c9347458b3")
    common.property(cs[2],"source:commit","3c772ea35b9245972e18999828f7b533e6fc57cc")
    common.property(cs[3],"source:commit","6e22fedb74cf0c9b6656e9fce8b7331db847c605")
    common.property(cs[4],"source:commit","7f07a129e8d77f4984fff8e623fd5be18ff42e74")
    common.property(cs[7],"source:commit","82e69999f91126589a28b70dd75b69fbcabe2711")
    common.property(cs[8],"source:commit","e77959bd33ba139156219bbe939206564062a5b3")
    common.property(cs[9],"source:commit","928adbca79502dbeb4cd6dc8194c31c36228e221")
    cs[1].purl="pkg:github/apache/nuttx@nuttx-13.1.1"
    cs[2].purl="pkg:github/apache/nuttx-apps@nuttx-13.1.1"
    cs[3].purl="pkg:github/lua/lua@v5.4.8"
    cs[4].purl="pkg:github/lvgl/lvgl@v9.2.2"
    cs[5].purl="pkg:generic/sqlite@3.55.0"
    cs[5].cpe="cpe:2.3:a:sqlite:sqlite:"..cs[5].version..":*:*:*:*:*:*:*"
    common.property(cs[5],"evidence:cpe-product-reference",
        "https://nvd.nist.gov/products/cpe/detail/9d40caee-e8ab-495d-9c32-7785c022ee94")
    common.property(cs[5],"evidence:cpe-version-source","Version from the retained SQLite amalgamation")
    cs[7].purl="pkg:github/mbed-tls/mbedtls@82e69999f91126589a28b70dd75b69fbcabe2711"
    cs[8].purl="pkg:github/lz4/lz4@e77959bd33ba139156219bbe939206564062a5b3"
    cs[9].purl="pkg:github/lieff/minimp3@928adbca79502dbeb4cd6dc8194c31c36228e221"
    for _,c in ipairs(cs) do common.property(c,"evidence:link-map-sha256",pin.map) end
    return r,{name="Feature Phone U5 reference",components=cs,dependencies={},
        coverage="Pinned reference binary and paired link map. Linked major components only; transitive and toolchain components are incomplete. Source pins from reference project lock; no claim about current working tree."}
end
