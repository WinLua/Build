-- CycloneDX 1.6 cryptographic inventory from reviewed SBOM components.
local bom = import("bom", {rootdir = os.scriptdir()})
local json = import("core.base.json")
local primitives = {kdf=true, drbg=true, hash=true, ["block-cipher"]=true, other=true}
local usages = {configured=true, included=true}

local function array(t, label)
    assert(type(t) == "table", label .. " must be an array")
    local n = 0
    for k in pairs(t) do
        assert(type(k) == "number" and k % 1 == 0 and k >= 1 and k <= #t, label .. " must be dense")
        n = n + 1
    end
    assert(n == #t, label .. " must be dense")
    return t
end

local function safe(s, label)
    assert(type(s) == "string" and s:match("%S"), "Missing " .. label)
    local lower = s:lower()
    assert(not lower:find("winlua_test_secret", 1, true)
        and not lower:find("-----begin", 1, true)
        and not lower:find("$argon2", 1, true)
        and not lower:find("$2b$", 1, true)
        and not lower:find("bearer%s+%S")
        and not lower:find("password%s*[:=]")
        and not lower:find("secret%s*[:=]")
        and not lower:find("token%s*[:=]")
        and not lower:find("api[_ %-]*key%s*[:=]"), "Secret-like " .. label)
    for word in s:gmatch("[%w]+") do
        assert(not (#word >= 32 and word:match("^%x+$")), "Hash-like " .. label)
    end
    return s
end

local function equal(a, b)
    if type(a) ~= type(b) then return false end
    if type(a) ~= "table" then return a == b end
    for k,v in pairs(a) do if not equal(v, b[k]) then return false end end
    for k in pairs(b) do if a[k] == nil then return false end end
    return true
end

local function only(t, allowed)
    for k in pairs(t) do assert(allowed[k], "Unexpected crypto field: " .. tostring(k)) end
end

local function build(receipt, profile, sbom)
    bom.validate(sbom)
    local expected = bom.generate(receipt, profile)
    assert(equal(expected.metadata, sbom.metadata), "SBOM receipt or metadata mismatch")
    local actual = {}
    for _, c in ipairs(sbom.components) do actual[c["bom-ref"]] = c end
    for _, c in ipairs(expected.components) do
        assert(equal(c, actual[c["bom-ref"]]), "SBOM component mismatch: " .. c["bom-ref"])
    end
    local expected_refs = {[expected.metadata.component["bom-ref"]] = true}
    for _, c in ipairs(expected.components) do expected_refs[c["bom-ref"]] = true end
    local actual_edges = {}
    for _, d in ipairs(sbom.dependencies) do actual_edges[d.ref] = d.dependsOn end
    for _, d in ipairs(expected.dependencies) do
        local filtered = {}
        for _, ref in ipairs(actual_edges[d.ref] or {}) do
            if expected_refs[ref] then filtered[#filtered+1] = ref end
        end
        assert(actual_edges[d.ref] and equal(filtered, d.dependsOn), "SBOM dependency mismatch: " .. d.ref)
    end
    local crypto = assert(profile.crypto, "Missing crypto inventory")
    only(crypto, {assets=true, required=true, coverage=true})
    local coverage = safe(crypto.coverage, "crypto coverage")
    local assets = array(crypto.assets, "crypto assets")
    local required = array(crypto.required, "required crypto assets")
    local refs, providers, nodes, deps = {}, {}, {}, {}
    for _, c in ipairs(sbom.components) do refs[c["bom-ref"]] = true end
    for _, asset in ipairs(assets) do
        assert(type(asset) == "table", "Invalid crypto asset")
        only(asset, {ref=true,name=true,primitive=true,provider=true,usage=true,evidence=true})
        local ref = safe(asset.ref, "asset reference")
        assert(not refs[ref] and ref ~= sbom.metadata.component["bom-ref"], "Duplicate asset reference: " .. ref)
        refs[ref] = true
        local name = safe(asset.name, "asset name")
        local tls = name == "TLS"
        if tls then
            assert(asset.primitive == nil or asset.primitive == "other", "Invalid TLS primitive")
        else
            assert(primitives[asset.primitive], "Unsupported crypto primitive")
        end
        assert(usages[asset.usage], "Unsupported crypto usage")
        local evidence = safe(asset.evidence, "crypto evidence")
        local provider = safe(asset.provider, "provider")
        local found
        for _, c in ipairs(sbom.components) do
            if c["bom-ref"] == provider or c.name == provider then
                assert(not found, "Ambiguous crypto provider: " .. provider)
                found = c
            end
        end
        assert(found and found.type == "library", "Unknown crypto provider: " .. provider)
        local pr = found["bom-ref"]
        safe(pr, "provider reference")
        safe(found.name, "provider name")
        if found.version then safe(found.version, "provider version") end
        if not providers[pr] then
            local c = {type=found.type, name=found.name, ["bom-ref"]=pr}
            if found.version then c.version = found.version end
            if found.purl then c.purl = safe(found.purl, "provider purl") end
            if found.hashes then c.hashes = found.hashes end
            providers[pr] = c
            nodes[#nodes+1] = c
        end
        local properties = {{name="winlua:crypto:usage",value=asset.usage},
                            {name="winlua:crypto:evidence",value=evidence}}
        local properties_crypto
        if tls then
            properties_crypto = {assetType="protocol", protocolProperties={type="tls"}}
        else
            properties_crypto = {assetType="algorithm", algorithmProperties={primitive=asset.primitive}}
        end
        nodes[#nodes+1] = {type="cryptographic-asset", name=name, ["bom-ref"]=ref,
            cryptoProperties=properties_crypto, properties=properties}
        deps[pr] = deps[pr] or {}
        table.insert(deps[pr], ref)
    end
    local seen, asset_refs = {}, {}
    for _, a in ipairs(assets) do asset_refs[a.ref] = true end
    for _, ref in ipairs(required) do
        safe(ref, "required reference")
        assert(not seen[ref], "Duplicate required crypto asset: " .. ref)
        seen[ref] = true
        assert(asset_refs[ref], "Missing required crypto asset: " .. ref)
    end
    local edges = {}
    for ref, children in pairs(deps) do edges[#edges+1] = {ref=ref, dependsOn=children} end
    local result = bom.generate(receipt, {name=profile.name .. "-crypto", version=profile.version,
        coverage=coverage, components=nodes, dependencies=edges})
    local root = result.metadata.component["bom-ref"]
    for _, d in ipairs(result.dependencies) do
        if d.ref == root then
            local keep = {}
            for _, ref in ipairs(d.dependsOn) do if not asset_refs[ref] then keep[#keep+1] = ref end end
            d.dependsOn = json.mark_as_array(keep)
        end
    end
    bom.validate(result)
    return result
end

function generate(receipt, profile, sbom)
    return build(receipt, profile, sbom)
end

function validate_pair(sbom, cbom, profile)
    bom.validate(sbom)
    bom.validate(cbom)
    local receipt = {}
    for _, p in ipairs(sbom.metadata.properties) do
        local key = p.name:match("^winlua:receipt:(.+)$")
        if key then
            assert(receipt[key] == nil, "Duplicate receipt property")
            receipt[key] = p.value
        end
    end
    local root = sbom.metadata.component
    assert(root.hashes and #root.hashes == 1 and root.hashes[1].alg == "SHA-256", "Missing receipt hash")
    receipt.sha256 = root.hashes[1].content
    assert(root["bom-ref"] == "urn:sha256:" .. receipt.sha256:lower(), "Receipt hash mismatch")
    assert(equal(build(receipt, profile, sbom), cbom), "CBOM differs from reviewed inventory")
    return true
end
