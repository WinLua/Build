function main(target)
    if not target or target == "--help" then
        print("Usage: winlua-build TARGET")
        print("Build and run the target's XMake tests in the current project.")
        return
    end
    import("modules.check", {rootdir = os.scriptdir()}).main(target)
end
