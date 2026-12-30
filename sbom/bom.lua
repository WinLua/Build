-- CycloneDX 1.6 inventory. References are explicit and stable across runs.
local json = import("core.base.json")

local function copy(value)
    if type(value) ~= "table" then return value end
    local result = {}
    for k, v in pairs(value) do result[k] = copy(v) end
    if json.is_marked_as_array(value) then json.mark_as_array(result) end
    return result
end

local function nonempty(value, label)
    assert(type(value) == "string" and value:match("%S"), "Missing " .. label)
    return value
end

local function array(value, label)
    assert(type(value) == "table", label .. " must be an array")
    local count = 0
    for k in pairs(value) do
        assert(type(k) == "number" and k >= 1 and k % 1 == 0 and k <= #value, label .. " must be an array")
        count = count + 1
    end
    assert(count == #value, label .. " must be dense")
    return value
end

local function ref(component)
    assert(type(component) == "table", "Invalid component")
    return nonempty(component["bom-ref"], "component bom-ref")
end

local function ordered(values)
    table.sort(values, function(a, b) return a < b end)
    return values
end

local function coverage_properties(coverage)
    local properties = {}
    local function add(key, value)
        properties[#properties + 1] = {
            name = "winlua:coverage:" .. key,
            value = tostring(value)
        }
    end
    if type(coverage) == "string" then
        add("statement", nonempty(coverage, "coverage"))
    else
        assert(type(coverage) == "table", "Explicit coverage is required")
        local keys = {}
        for k in pairs(coverage) do
            assert(type(k) == "string" or (type(k) == "number" and k >= 1 and k % 1 == 0), "Invalid coverage key")
            keys[#keys + 1] = k
        end
        assert(#keys > 0, "Explicit coverage is required")
        table.sort(keys, function(a, b) return tostring(a) < tostring(b) end)
        for _, k in ipairs(keys) do
            local v = coverage[k]
            assert(type(v) == "string" or type(v) == "boolean", "Coverage values must be strings or booleans")
            if type(k) == "number" then add(tostring(k), nonempty(v, "coverage statement"))
            else add(nonempty(k, "coverage key"), v) end
        end
    end
    return properties
end

local function validate_component(c)
    ref(c)
    local types = {application=true, framework=true, library=true, container=true, platform=true,
        ["operating-system"]=true, device=true, ["device-driver"]=true, firmware=true,
        file=true, machine=true, ["data"]=true, ["cryptographic-asset"]=true,
        ["model"]=true, ["machine-learning-model"]=true}
    assert(types[c.type], "Invalid component type: " .. tostring(c.type))
    nonempty(c.name, "component name")
    if c.hashes then
        local lengths = {["SHA-1"]=40, ["SHA-256"]=64, ["SHA-384"]=96, ["SHA-512"]=128,
            ["MD5"]=32, ["SHA3-256"]=64, ["SHA3-384"]=96, ["SHA3-512"]=128,
            ["BLAKE2b-256"]=64, ["BLAKE2b-384"]=96, ["BLAKE2b-512"]=128,
            ["BLAKE3"]=64}
        for _, h in ipairs(array(c.hashes, "hashes")) do
            assert(lengths[h.alg] and type(h.content) == "string" and
                #h.content == lengths[h.alg] and h.content:match("^%x+$"), "Invalid component hash")
        end
    end
    assert(not c.components, "Nested components are unsupported; flatten them with explicit references")
end

function validate(bom)
    assert(type(bom) == "table" and bom.bomFormat == "CycloneDX" and bom.specVersion == "1.6"
        and bom.version == 1, "Expected CycloneDX 1.6 version 1")
    assert(type(bom.metadata) == "table", "Missing metadata")
    local root = bom.metadata.component
    validate_component(root)
    local refs = {[ref(root)] = true}
    local previous
    for _, c in ipairs(array(bom.components, "components")) do
        validate_component(c)
        local r = ref(c)
        assert(not refs[r], "Duplicate component reference: " .. r)
        assert(not previous or previous < r, "Components must be ordered by bom-ref")
        refs[r], previous = true, r
    end
    local seen = {}
    previous = nil
    for _, d in ipairs(array(bom.dependencies, "dependencies")) do
        local r = nonempty(d.ref, "dependency ref")
        assert(refs[r] and not seen[r], "Unknown or duplicate dependency ref: " .. r)
        assert(not previous or previous < r, "Dependencies must be ordered by ref")
        seen[r], previous = true, r
        local last
        for _, child in ipairs(array(d.dependsOn, "dependsOn")) do
            assert(refs[child] and child ~= r, "Unknown or self dependency: " .. tostring(child))
            assert(not last or last < child, "Dependencies must be unique and ordered")
            last = child
        end
    end
    for r in pairs(refs) do assert(seen[r], "Missing dependency record: " .. r) end
    local coverage = false
    for _, p in ipairs(array(bom.metadata.properties, "metadata properties")) do
        nonempty(p.name, "property name")
        assert(type(p.value) == "string", "Invalid property value")
        if p.name:match("^winlua:coverage:") and p.value:match("%S") then coverage = true end
    end
    assert(coverage, "Missing coverage declaration")
    return true
end

function generate(receipt, profile, catalog)
    assert(type(receipt) == "table" and type(profile) == "table", "Receipt and profile required")
    for _, k in ipairs({"target", "platform", "mode", "artifact", "sha256"}) do
        nonempty(receipt[k], "receipt " .. k)
    end
    assert(#receipt.sha256 == 64 and receipt.sha256:match("^%x+$"), "Invalid receipt SHA-256")
    nonempty(profile.name, "profile name")
    if profile.version then nonempty(profile.version, "profile version") end
    local rootref = "urn:sha256:" .. receipt.sha256:lower()
    local props = coverage_properties(profile.coverage)
    props[#props + 1] = {name="winlua:profile", value=profile.name}
    for _, k in ipairs({"target", "platform", "mode", "artifact", "source_revision", "built_at_utc", "build_options"}) do
        if receipt[k] then
            nonempty(receipt[k], "receipt " .. k)
            props[#props + 1] = {name="winlua:receipt:" .. k, value=receipt[k]}
        end
    end
    local root = {type="application", name=receipt.target, version=profile.version,
        ["bom-ref"]=rootref, hashes={{alg="SHA-256", content=receipt.sha256:lower()}}}
    local components, refs, edges = {}, {[rootref]=true}, {[rootref]={}}
    local function add_components(list, origin)
        for _, c in ipairs(array(list, origin .. " components")) do
            validate_component(c)
            local r = ref(c)
            -- Reject collisions, including equal entries: provenance must never be silently lost.
            assert(not refs[r], "Duplicate component reference: " .. r)
            refs[r], edges[r] = true, {}
            local item = copy(c)
            item.properties = item.properties or {}
            item.properties[#item.properties + 1] = {name="winlua:inventory:origin", value=origin}
            components[#components + 1] = item
            if origin == "profile" then edges[rootref][r] = true end
        end
    end
    add_components(profile.components, "profile")
    if catalog then
        assert(catalog.bomFormat == "CycloneDX", "Catalog must be CycloneDX JSON")
        for _, k in ipairs({"serialNumber", "specVersion", "version"}) do
            if catalog[k] then
                props[#props + 1] = {name="winlua:catalog:" .. k, value=tostring(catalog[k])}
            end
        end
        -- Preserve upstream metadata component as an inventory node if supplied.
        if catalog.metadata and catalog.metadata.component then
            add_components({catalog.metadata.component}, "catalog")
            edges[rootref][ref(catalog.metadata.component)] = true
        end
        add_components(catalog.components or {}, "catalog")
    end
    local function add_dependencies(list)
        for _, d in ipairs(array(list or {}, "input dependencies")) do
            assert(refs[d.ref], "Unknown dependency source: " .. tostring(d.ref))
            for _, child in ipairs(array(d.dependsOn or {}, "input dependsOn")) do
                assert(refs[child] and child ~= d.ref, "Unknown or self dependency: " .. tostring(child))
                edges[d.ref][child] = true
            end
        end
    end
    add_dependencies(profile.dependencies)
    if catalog then add_dependencies(catalog.dependencies) end
    table.sort(components, function(a,b) return ref(a) < ref(b) end)
    local keys, dependencies = {}, {}
    for r in pairs(refs) do keys[#keys + 1] = r end
    for _, r in ipairs(ordered(keys)) do
        local children = {}
        for child in pairs(edges[r]) do children[#children + 1] = child end
        dependencies[#dependencies + 1] = {ref=r, dependsOn=json.mark_as_array(ordered(children))}
    end
    local bom = {bomFormat="CycloneDX", specVersion="1.6", version=1,
        metadata={timestamp=receipt.built_at_utc, component=root, properties=props},
        components=json.mark_as_array(components), dependencies=json.mark_as_array(dependencies)}
    if catalog and catalog.metadata and catalog.metadata.tools then
        bom.metadata.tools = copy(catalog.metadata.tools)
    end
    validate(bom)
    return bom
end
