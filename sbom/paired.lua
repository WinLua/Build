-- Shared receipt-bound inventories. The shared tool does not import a consumer.
local base = os.scriptdir()
local json = import("core.base.json")
local bom = import("bom", {rootdir=base})
local cbom = import("cbom", {rootdir=base})

local function save(file, value)
    io.writefile(file, assert(json.encode(value,{indent=true})) .. "\n")
end

local function identity(receipt, artifact)
    assert(os.isfile(artifact), "Missing artifact")
    assert(receipt.artifact == path.filename(artifact), "Receipt artifact name mismatch")
    assert(receipt.sha256 == hash.sha256(artifact), "Receipt artifact digest mismatch")
    assert(type(receipt.source_revision)=="string" and receipt.source_revision:match("%S"),"Missing revision")
    assert(type(receipt.build_options)=="string" and receipt.build_options:match("%S"),"Missing build options")
end

local function scan(value)
    if type(value)=="table" then
        for k,v in pairs(value) do
            if type(k)=="string" then
                local key=k:lower():gsub("[^a-z]","")
                assert(key~="password" and key~="passwordhash" and key~="secret" and key~="token"
                    and key~="sessionid" and key~="privatekey" and key~="apikey" and key~="authorization",
                    "Refusing sensitive field in inventory")
            end
            scan(k); scan(v)
        end
    elseif type(value)=="string" then
        local text=value:lower()
        assert(not (text:find("winlua_test_secret",1,true) or text:find("-----begin [^\n]*private key")
            or text:find("$argon2",1,true) or text:find("ghp_",1,true)
            or text:find("github_pat_",1,true) or text:find("winlua_session=",1,true)
            or text:find("bearer%s+%S") or text:find("password%s*[:=]") or text:find("token%s*[:=]")
            or text:find("secret%s*[:=]") or text:find("api[_ %-]*key%s*[:=]")
            or text:find("$2[aby]%$") or text:find("/users/",1,true) or text:find("/home/",1,true)),
            "Refusing sensitive data in inventory")
    end
end

local function schema(sb,cb)
    local python = os.getenv("WINLUA_SCHEMA_PYTHON") or "python3"
    local schemas = assert(os.getenv("WINLUA_SCHEMA_DIR"),"Set WINLUA_SCHEMA_DIR to pinned schema directory")
    local script = path.join(base,"validate_schema.py")
    local result = os.iorunv(python,{script,schemas,sb,cb})
    return result:trim()
end

local function document(file)
    local value = json.loadfile(file)
    assert(type(value)=="table", "Missing or invalid evidence JSON")
    return value
end

local function equal(a,b)
    if type(a)~=type(b) then return false end
    if type(a)~="table" then return a==b end
    for k,v in pairs(a) do if not equal(v,b[k]) then return false end end
    for k in pairs(b) do if a[k]==nil then return false end end
    return true
end

local function check(artifact, dir)
    local receiptfile, manifest=path.join(dir,"receipt.json"),path.join(dir,"manifest.json")
    local sb,cb=path.join(dir,"sbom.cdx.json"),path.join(dir,"cbom.cdx.json")
    local receipt,profile=document(receiptfile),document(manifest)
    identity(receipt,artifact)
    scan(receipt); scan(profile)
    local software,crypto=document(sb),document(cb)
    scan(software); scan(crypto)
    assert(equal(software,bom.generate(receipt,profile)), "SBOM differs from receipt or manifest")
    assert(cbom.validate_pair(software,crypto,profile))
    local result = {format="CycloneDX 1.6 JSON", validation="schema + paired references",
        artifact_sha256=receipt.sha256, source_revision=receipt.source_revision,
        target=receipt.target, platform=receipt.platform, build_options=receipt.build_options,
        sbom_sha256=hash.sha256(sb), cbom_sha256=hash.sha256(cb),
        receipt_sha256=hash.sha256(receiptfile), profile_sha256=hash.sha256(manifest),
        validator=schema(sb,cb), generator_sha256=hash.sha256(path.join(base,"paired.lua")),
        sbom_tool_sha256=hash.sha256(path.join(base,"bom.lua")),
        cbom_tool_sha256=hash.sha256(path.join(base,"cbom.lua")),
        validator_sha256=hash.sha256(path.join(base,"validate_schema.py"))}
    identity(receipt,artifact)
    assert(hash.sha256(sb)==result.sbom_sha256 and hash.sha256(cb)==result.cbom_sha256,
        "Inventory changed during validation")
    return result
end

function generate(artifact, receipt, profile, dir)
    assert(not os.exists(dir), "Choose a new evidence directory")
    identity(receipt,artifact)
    scan(receipt); scan(profile)
    local software = bom.generate(receipt,profile)
    local crypto = cbom.generate(receipt,profile,software)
    scan(software); scan(crypto)
    assert(cbom.validate_pair(software,crypto,profile))
    local stage = dir .. ".partial"
    assert(not os.exists(stage), "Existing partial result")
    os.mkdir(stage)
    save(path.join(stage,"receipt.json"),receipt)
    save(path.join(stage,"manifest.json"),profile)
    save(path.join(stage,"sbom.cdx.json"),software)
    save(path.join(stage,"cbom.cdx.json"),crypto)
    local result=check(artifact,stage)
    save(path.join(stage,"validation.json"),result)
    os.mv(stage,dir)
    return result
end

function verify(artifact,dir)
    local result=check(artifact,dir)
    assert(equal(result,document(path.join(dir,"validation.json"))), "Evidence digest or validator mismatch")
    return true
end
