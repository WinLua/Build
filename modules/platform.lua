local platforms = {
    linux = {x86_64 = "linux-x64", arm64 = "linux-arm64"},
    windows = {x86_64 = "windows-x64", arm64 = "windows-arm64"},
    macosx = {arm64 = "macos-arm64"}
}

function identify(plat, arch)
    local normalized = ({x64 = "x86_64", amd64 = "x86_64", aarch64 = "arm64"})[arch] or arch
    return platforms[plat] and platforms[plat][normalized] or nil
end

function host()
    return identify(os.host(), os.arch())
end
