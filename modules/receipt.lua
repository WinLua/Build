local platform = import("modules.platform", {rootdir = os.projectdir()})
local json = import("core.base.json")
local config = import("core.project.config")

local function revision()
    local ci = os.getenv("GITHUB_SHA") or os.getenv("CI_COMMIT_SHA")
    if ci and #ci > 0 then return ci end
    local dotgit = path.join(os.projectdir(), ".git")
    if os.isdir(dotgit) or os.isfile(dotgit) then
        local value
        try {
            function()
                value = os.iorunv("git", {"-C", os.projectdir(), "rev-parse", "HEAD"})
            end,
            catch {function() end}
        }
        if value and value:match("^%x+") then return (value:gsub("%s+$", "")) end
    end
    return "unrecorded"
end

function write(target, name)
    local id = platform.identify(target:plat(), target:arch())
    assert(id, "Unsupported build platform " .. target:plat() .. "/" .. target:arch())
    local file = target:targetfile()
    local mode = config.get("mode") or "release"
    local receipt = {
        schema = 1,
        target = name,
        platform = id,
        mode = mode,
        artifact = path.filename(file),
        sha256 = hash.sha256(file),
        built_at_utc = os.date("!%Y-%m-%dT%H:%M:%SZ"),
        source_revision = revision()
    }
    local output = path.join(os.projectdir(), "build", "receipts", id, mode, name .. ".json")
    os.mkdir(path.directory(output))
    json.savefile(output, receipt)
end
