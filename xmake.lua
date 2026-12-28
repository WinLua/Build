set_project("winlua-build")
set_version("0.1.0")
set_languages("c11")

target("cpu-smoke")
    set_kind("binary")
    add_files("src/cpu_smoke.c")
    add_tests("smoke")
    after_build(function(target)
        import("modules.receipt", {rootdir = os.projectdir()}).write(target, "cpu-smoke")
    end)
target_end()

task("wlbuild-check")
    set_menu {
        usage = "xmake wlbuild-check",
        description = "Build and test a configured target",
        options = {
            {nil, "target", "kv", "cpu-smoke", "Target with XMake tests"}
        }
    }
    on_run(function()
        local option = import("core.base.option")
        import("modules.check", {rootdir = os.projectdir()}).main(option.get("target"))
    end)
task_end()

task("wlbuild-sbom")
    set_menu {
        usage = "xmake wlbuild-sbom --receipt=FILE --artifact=FILE --manifest=FILE --out=DIR",
        description = "Generate or scan a build receipt's CycloneDX SBOM",
        options = {
            {nil, "receipt", "kv", nil, "Build receipt JSON"},
            {nil, "artifact", "kv", nil, "Built artifact"},
            {nil, "manifest", "kv", nil, "Project inventory JSON"},
            {nil, "out", "kv", nil, "New evidence directory"},
            {nil, "linked-evidence", "kv", nil, "Companion build evidence file"},
            {nil, "source-revision", "kv", nil, "Source revision when absent from the receipt"},
            {nil, "scan", "k", nil, "Run the offline Grype scan"},
            {nil, "fail-on", "kv", nil, "Severity threshold for --scan"},
            {nil, "validator", "kv", nil, "Optional CycloneDX CLI executable"}
        }
    }
    on_run(function()
        local option = import("core.base.option")
        local command = option.get("scan") and "run" or "generate"
        local args = {"lua", path.join(os.projectdir(),"sbom","main.lua"), command}
        for _, name in ipairs({"receipt","artifact","manifest","out"}) do
            table.insert(args,"--"..name)
            table.insert(args,assert(option.get(name),"--"..name.." is required"))
        end
        for _, name in ipairs({"fail-on","validator","linked-evidence","source-revision"}) do
            local value=option.get(name)
            if value then
                table.insert(args,"--"..name)
                table.insert(args,value)
            end
        end
        assert(command=="run" or not option.get("fail-on"),"--fail-on requires --scan")
        os.vrunv(os.programfile(),args)
    end)
task_end()
