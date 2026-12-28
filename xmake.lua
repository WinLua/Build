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
        local target = option.get("target")
        assert(target:match("^[%w_%-]+$"), "Invalid target name")
        local program = os.programfile()
        os.execv(program, {"build", target})
        os.execv(program, {"test", target .. "/*"})
    end)
task_end()
