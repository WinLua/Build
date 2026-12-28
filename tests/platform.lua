function main()
    local platform = import("modules.platform", {rootdir = os.projectdir()})
    local cases = {
        {"linux", "x86_64", "linux-x64"},
        {"linux", "aarch64", "linux-arm64"},
        {"windows", "x64", "windows-x64"},
        {"windows", "arm64", "windows-arm64"},
        {"macosx", "arm64", "macos-arm64"}
    }
    for _, case in ipairs(cases) do
        assert(platform.identify(case[1], case[2]) == case[3], "Platform mapping failed")
    end
    assert(platform.identify("macosx", "x86_64") == nil)
    assert(platform.identify("linux", "i386") == nil)
    print("Platform mapping passed")
end
