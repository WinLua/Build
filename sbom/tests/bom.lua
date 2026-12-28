local bom = import("bom", {rootdir = path.join(os.scriptdir(), "..")})
local json = import("core.base.json")
local function fails(action)
    local failed = false
    try {
        action,
        catch {function() failed = true end}
    }
    return failed
end
local receipt = {target="cpu-smoke", platform="linux-x64", mode="release", artifact="cpu-smoke",
    sha256=string.rep("a", 64), source_revision="abc", built_at_utc="2026-12-28T00:00:00Z"}
local profile = {name="smoke", version="1", coverage={"Declared build inventory only"},
    components={{type="library", name="z", ["bom-ref"]="z"}, {type="library", name="a", ["bom-ref"]="a"}},
    dependencies={{ref="z", dependsOn={"a"}}}}
local result = bom.generate(receipt, profile)
assert(bom.validate(result))
assert(result.components[1]["bom-ref"] == "a")
assert(json.encode(result):find('"dependsOn":%[%]'), "Empty dependencies must encode as arrays")
local catalog = {bomFormat="CycloneDX", specVersion="1.6", components={{type="library", name="b", ["bom-ref"]="b"}},
    dependencies={{ref="b", dependsOn={"a"}}}}
assert(bom.validate(bom.generate(receipt, profile, catalog)))
catalog.components[1]["bom-ref"] = "a"
assert(fails(function() bom.generate(receipt, profile, catalog) end), "Duplicate refs must fail")
profile.dependencies = {{ref="missing", dependsOn={"a"}}}
assert(fails(function() bom.generate(receipt, profile) end), "Unknown refs must fail")
profile.dependencies = {}
profile.coverage = nil
assert(fails(function() bom.generate(receipt, profile) end), "Coverage must be required")
print("SBOM tests passed")
