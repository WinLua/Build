local function rejected(fn)
    local failed=false
    try {fn, catch {function() failed=true end}}
    assert(failed,"expected rejection")
end
function main()
    local root=path.join(os.scriptdir(),"..")
    local lp=import("profiles.luapersist",{rootdir=root})
    local win=import("profiles.winlua4",{rootdir=root})
    local fp=import("profiles.feature_phone",{rootdir=root})
    local fixture=path.join(os.scriptdir(),"fixtures","sdk")
    local receipt,profile=lp.load({artifact=path.join(fixture,"sdk.sha256"),repo=fixture,variant="baseline"})
    assert(receipt.sha256 and receipt.mode=="sdk-baseline" and #profile.components==1)
    rejected(function() lp.load({artifact=path.join(fixture,"example.lua"),repo=fixture}) end)
    rejected(function() win.load({artifact=path.join(fixture,"example.lua"),mode="runtime",platform="x64"}) end)
    rejected(function() fp.load({artifact=path.join(fixture,"example.lua"),compiler="gcc",evidence=fixture}) end)
    print("Profile fixture and rejection checks passed")
end
