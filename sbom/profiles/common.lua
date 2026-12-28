local json = import("core.base.json")
function receipt(o, target, platform, mode)
    local artifact = assert(o.artifact, "artifact is required")
    assert(os.isfile(artifact), "artifact not found: " .. artifact)
    local r = {target=target, platform=platform, mode=mode,
        artifact=path.filename(artifact), sha256=hash.sha256(artifact)}
    if o.source_revision then r.source_revision = o.source_revision end
    return r
end
function component(ref, name, version, license, url)
    local c = {type="library", ["bom-ref"]=ref, name=name}
    if version then c.version=version end
    if license then c.licenses={{license={id=license}}} end
    if url then c.externalReferences={{type="vcs",url=url}} end
    return c
end
function property(c, name, value)
    c.properties = c.properties or {}
    table.insert(c.properties, {name=name,value=value})
end
function readjson(file)
    assert(os.isfile(file), "missing JSON: " .. file)
    return json.loadfile(file)
end
