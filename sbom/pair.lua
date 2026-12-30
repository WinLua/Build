local json = import("core.base.json")
local paired = import("paired", {rootdir=os.scriptdir()})
function main(action,artifact,dir,receipt,manifest)
    assert(action and artifact and dir, "Expected generate ARTIFACT OUT RECEIPT MANIFEST or verify ARTIFACT OUT")
    if action=="generate" then
        assert(receipt and manifest, "Receipt and manifest are required")
        paired.generate(artifact,assert(json.loadfile(receipt)),assert(json.loadfile(manifest)),dir)
    elseif action=="verify" then
        paired.verify(artifact,dir)
    else
        raise("Expected generate or verify")
    end
    print("Validated paired CycloneDX inventories in " .. dir)
end
