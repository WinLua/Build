local root = path.join(os.scriptdir(), "..")
local bom = import("bom", {rootdir=root})
local cbom = import("cbom", {rootdir=root})
local function fails(fn)
    local failed = false
    try {fn, catch {function() failed = true end}}
    assert(failed, "Expected failure")
end
local receipt = {target="web", platform="macos-arm64", mode="release", artifact="web.zip",
    sha256=string.rep("a",64), source_revision="abc123", built_at_utc="2026-12-30T00:00:00Z"}
local profile = {name="local", version="1", coverage="Reviewed dependencies",
    components={{type="library", name="libsodium", version="1.0.21", ["bom-ref"]="lib:sodium"},
                {type="library", name="openssl", version="3", ["bom-ref"]="lib:ssl"}},
    crypto={coverage="Reviewed configured primitives; TLS is deployment dependent",
        required={"crypto:argon2id", "crypto:random"},
        assets={{ref="crypto:argon2id", name="Argon2id", primitive="kdf", provider="libsodium",
                 usage="configured", evidence="native/web_native.cpp crypto_pwhash_str_alg"},
                {ref="crypto:random", name="OS random", primitive="other", provider="lib:sodium",
                 usage="configured", evidence="randombytes_buf backed by OS RNG"},
                {ref="crypto:tls", name="TLS", provider="openssl", usage="included",
                 evidence="HTTP TLS capability"}}}}
local sb = bom.generate(receipt, profile)
local cb = cbom.generate(receipt, profile, sb)
assert(cbom.validate_pair(sb, cb, profile))
local nodes, edges = {}, {}
for _, c in ipairs(cb.components) do nodes[c["bom-ref"]] = c end
assert(nodes["crypto:argon2id"].cryptoProperties.algorithmProperties.primitive == "kdf")
assert(nodes["crypto:tls"].cryptoProperties.protocolProperties.type == "tls")
for _, d in ipairs(cb.dependencies) do edges[d.ref] = d.dependsOn end
assert(#edges["lib:sodium"] == 2 and #edges["lib:ssl"] == 1)
local root_ref = sb.metadata.component["bom-ref"]
for _, d in ipairs(sb.dependencies) do
    if d.ref == root_ref then
        local removed = table.remove(d.dependsOn)
        fails(function() cbom.validate_pair(sb, cb, profile) end)
        table.insert(d.dependsOn, removed)
    end
end
edges["lib:sodium"][1] = "crypto:missing"
fails(function() cbom.validate_pair(sb, cb, profile) end)
cb = cbom.generate(receipt, profile, sb)
cb.metadata.component.hashes[1].content = string.rep("b",64)
fails(function() cbom.validate_pair(sb, cb, profile) end)
profile.crypto.required[1] = "crypto:missing"
fails(function() cbom.generate(receipt, profile, sb) end)
profile.crypto.required[1] = "crypto:argon2id"
profile.crypto.assets[1].provider = "unknown"
fails(function() cbom.generate(receipt, profile, sb) end)
profile.crypto.assets[1].provider = "libsodium"
profile.crypto.assets[2].ref = "crypto:argon2id"
fails(function() cbom.generate(receipt, profile, sb) end)
profile.crypto.assets[2].ref = "crypto:random"
for _, secret in ipairs({"WINLUA_TEST_SECRET", "-----BEGIN PRIVATE KEY-----",
    "password=hello", string.rep("f",64), "$argon2id$v=19", "Bearer abc"}) do
    profile.crypto.assets[1].evidence = secret
    fails(function() cbom.generate(receipt, profile, sb) end)
end
profile.crypto.assets, profile.crypto.required = {}, {}
assert(cbom.validate_pair(sb, cbom.generate(receipt, profile, sb), profile))
print("CBOM pair tests passed")
