local json = import("core.base.json")
local base = os.scriptdir()
local cdx = import("bom", {rootdir = base})

local help = [[
winlua.sbom 0.2.1

  generate --artifact PATH --receipt FILE --manifest FILE --out DIR
  generate --artifact PATH --profile NAME --out DIR [profile options]
  validate --sbom FILE [--validator PATH]
  scan     --sbom FILE --out DIR [--fail-on SEVERITY] [--db-cache DIR]
  review   --sbom FILE --advisories FILE --out DIR [--validator PATH]
  run      <generate options> [scan options]

Profiles: feature_phone, winlua4, luapersist.
Profile options: --evidence DIR --repo DIR --compiler gcc|clang --platform ID
                 --mode MODE --version VERSION --variant NAME
                 --source-revision REVISION.
Optional local Syft catalog: --catalog-source PATH [--syft PATH].
Optional linked evidence: --linked-evidence FILE.
Optional scanner and CycloneDX CLI paths: --grype PATH --validator PATH.
An output directory must be new or empty. Scans use an existing Grype
database offline. A scanner failure never becomes a clean report.
]]

local fields = {
    artifact=true, receipt=true, manifest=true, profile=true, out=true, sbom=true, advisories=true,
    evidence=true, repo=true, compiler=true, platform=true, mode=true, version=true, variant=true,
    ["source-revision"]=true, ["linked-evidence"]=true,
    ["catalog-source"]=true, syft=true, grype=true, validator=true,
    ["db-cache"]=true, ["fail-on"]=true
}
local profiles = {feature_phone=true, winlua4=true, luapersist=true}
local severity = {negligible=1, low=2, medium=3, high=4, critical=5}
local scanner_env = {
    GRYPE_DB_AUTO_UPDATE="false", GRYPE_CHECK_FOR_APP_UPDATE="false",
    GRYPE_DB_VALIDATE_AGE="true", GRYPE_EXTERNAL_SOURCES_ENABLE="false",
    GRYPE_DB_MAX_ALLOWED_BUILT_AGE="120h", GRYPE_ADD_CPES_IF_NONE="false",
    SYFT_CHECK_FOR_APP_UPDATE="false"
}

local function parse(args)
    local opts = {}
    for i = 1, #args, 2 do
        local key = args[i]:match("^%-%-([%w-]+)$")
        assert(fields[key], "Unknown option " .. tostring(args[i]))
        assert(not opts[key] and args[i+1] and not args[i+1]:match("^%-%-"), "Expected one value for " .. args[i])
        opts[key] = args[i+1]
    end
    return opts
end

local function document(file)
    assert(file and os.isfile(file), "JSON input file required")
    local value, err = json.loadfile(file)
    assert(type(value) == "table", "Invalid JSON document " .. file .. ": " .. tostring(err or "expected an object"))
    return value
end

local function save(file, value)
    local encoded = assert(json.encode(value, {indent=true}))
    io.writefile(file .. ".tmp", encoded .. "\n")
    os.mv(file .. ".tmp", file)
end

local function directory(output)
    assert(output and #output > 0, "--out is required")
    local dir = path.absolute(output)
    if os.isdir(dir) then
        assert(#os.files(path.join(dir,"*"))==0 and #os.dirs(path.join(dir,"*"))==0,
               "Use a new or empty evidence directory")
    else
        os.mkdir(dir)
    end
    assert(os.isdir(dir), "Could not create output directory")
    return dir
end

local function scanner_environment(opts)
    -- Environment variables override Grype/Syft configuration. Reject inherited
    -- settings that could silently alter matching or catalog coverage.
    for key in pairs(os.getenvs()) do
        local upper = key:upper()
        if upper:match("^GRYPE_") or upper:match("^SYFT_") then
            assert(scanner_env[upper] ~= nil or upper == "GRYPE_DB_CACHE_DIR",
                "Unsupported inherited scanner setting " .. key .. "; unset it before running")
        end
    end
    local env = {}
    for key,value in pairs(scanner_env) do env[key]=value end
    if opts["db-cache"] then env.GRYPE_DB_CACHE_DIR=path.absolute(opts["db-cache"]) end
    return env
end

local function tool_identity(program)
    local resolved
    if os.isfile(program) then
        resolved = path.absolute(program)
    else
        local find_program = import("lib.detect.find_program")
        resolved = find_program(program)
    end
    local identity = {command=program}
    if resolved and os.isfile(resolved) then
        identity.path = path.absolute(resolved)
        identity.sha256 = hash.sha256(resolved)
    end
    return identity
end

local function check_tool(identity)
    if identity.path then
        assert(os.isfile(identity.path) and hash.sha256(identity.path)==identity.sha256,
            "Tool executable changed: " .. identity.path)
    end
end

local function record_version(identity, args)
    try {
        function() identity.version=os.iorunv(identity.path or identity.command,args) end,
        catch {function() identity.version_unavailable=true end}
    }
end

local function snapshot_file(file)
    assert(file and os.isfile(file), "Evidence file missing: " .. tostring(file))
    return {path=path.absolute(file), sha256=hash.sha256(file)}
end

local function snapshot_source(source)
    if os.isfile(source) then
        return {kind="file", file=snapshot_file(source)}
    end
    assert(os.isdir(source), "Catalog source must be a local file or directory")
    local files = {}
    for _, file in ipairs(os.files(path.join(source, "**"))) do
        files[#files+1] = {path=path.relative(file, source), sha256=hash.sha256(file)}
    end
    table.sort(files, function(a,b) return a.path < b.path end)
    assert(#files > 0, "Catalog source directory is empty")
    return {kind="directory", path=path.absolute(source), files=files}
end

local function same_snapshot(a, b)
    if a.kind ~= b.kind then return false end
    if a.kind == "file" then return a.file.path==b.file.path and a.file.sha256==b.file.sha256 end
    if a.path ~= b.path or #a.files ~= #b.files then return false end
    for i, file in ipairs(a.files) do
        if file.path ~= b.files[i].path or file.sha256 ~= b.files[i].sha256 then return false end
    end
    return true
end

local function validator(file, opts)
    local bom = document(file)
    cdx.validate(bom)
    if not opts.validator then return "structural",bom end
    local tool = tool_identity(opts.validator)
    record_version(tool, {"--version"})
    os.vrunv(tool.path or opts.validator, {"validate", "--input-file", file, "--input-format", "json",
        "--input-version", "v" .. bom.specVersion:gsub("%.","_"), "--fail-on-errors"})
    check_tool(tool)
    return "cyclonedx-schema",bom,tool
end

local function generate(out, opts)
    assert(opts.artifact and os.isfile(opts.artifact), "--artifact must be a built file")
    opts.artifact=path.absolute(opts.artifact)
    local inputs = {artifact=snapshot_file(opts.artifact)}
    if opts.receipt then inputs.receipt=snapshot_file(opts.receipt) end
    if opts.manifest then inputs.manifest=snapshot_file(opts.manifest) end
    if opts["linked-evidence"] then inputs.linked_evidence=snapshot_file(opts["linked-evidence"]) end
    if opts.profile=="feature_phone" and opts.evidence then
        assert(opts.compiler=="gcc" or opts.compiler=="clang", "compiler gcc or clang required")
        inputs.link_map=snapshot_file(path.join(opts.evidence,opts.compiler.."-link.map"))
        inputs.revisions=snapshot_file(path.join(opts.evidence,"revisions.txt"))
    end
    local catalog_source
    if opts["catalog-source"] then
        catalog_source=path.absolute(opts["catalog-source"])
        inputs.catalog_source=snapshot_source(catalog_source)
    end
    local receipt, profile
    if opts.profile then
        assert(profiles[opts.profile] and not opts.receipt and not opts.manifest,
               "Select a bundled profile or use --receipt and --manifest")
        receipt,profile=import("profiles."..opts.profile,{rootdir=base}).load(opts)
    else
        receipt,profile=document(opts.receipt),document(opts.manifest)
    end
    if opts["source-revision"] then
        assert(not receipt.source_revision or receipt.source_revision==opts["source-revision"],
            "Source revision differs from receipt")
        receipt.source_revision=opts["source-revision"]
    end
    local artifact_hash=hash.sha256(opts.artifact)
    assert(type(receipt.sha256)=="string" and receipt.sha256:lower()==artifact_hash:lower(),
           "Artifact SHA-256 differs from the build receipt")
    local evidence={artifact_sha256=artifact_hash, adapter=opts.profile or "manifest", inputs=inputs}
    local catalog
    if opts["catalog-source"] then
        local local_path = catalog_source
        assert(os.isdir(local_path) or os.isfile(local_path), "--catalog-source must be a local directory or file")
        local source = (os.isdir(local_path) and "dir:" or "file:") .. local_path
        local syft = opts.syft or "syft"
        local catalog_file=path.join(out,"catalog.syft.cdx.json")
        local env=scanner_environment(opts)
        local tool=tool_identity(syft)
        evidence.syft=tool
        evidence.syft_version=os.iorunv(tool.path or syft,{"version"},{envs=env})
        tool.version=evidence.syft_version
        local config=path.join(out,"syft-config.json")
        save(config,{})
        evidence.syft_config_sha256=hash.sha256(config)
        os.vrunv(tool.path or syft,{"--config",config,"scan",source,"--quiet","-o","cyclonedx-json@1.6="..catalog_file},{envs=env})
        check_tool(tool)
        assert(hash.sha256(config)==evidence.syft_config_sha256, "Syft configuration changed")
        evidence.catalog_relationship=local_path==opts.artifact and "artifact" or "supplemental-unverified"
        catalog=document(catalog_file)
        evidence.catalog_sha256=hash.sha256(catalog_file)
    end
    local function check_inputs()
        for key, input in pairs(inputs) do
            if key=="catalog_source" then
                assert(same_snapshot(input,snapshot_source(catalog_source)), "Catalog input changed during generation")
            else
                assert(os.isfile(input.path) and hash.sha256(input.path)==input.sha256,
                    "Input changed during generation: "..key)
            end
        end
    end
    check_inputs()
    -- Recheck adapter-specific evidence, including SDK files named by a manifest.
    if opts.profile then import("profiles."..opts.profile,{rootdir=base}).load(opts) end
    local result = cdx.generate(receipt,profile,catalog)
    local file=path.join(out,"artifact.cdx.json")
    save(file,result)
    local validation, _, validator_tool=validator(file,opts)
    check_inputs()
    evidence.validation=validation
    evidence.validator=validator_tool
    evidence.sbom_sha256=hash.sha256(file)
    save(path.join(out,"receipt.json"),receipt)
    save(path.join(out,"sbom-evidence.json"),evidence)
    print("SBOM "..file)
    return file
end

local function json_array(value, label)
    assert(type(value)=="table" and (#value>0 or json.is_marked_as_array(value)), label.." must be a JSON array")
    local count=0
    for k in pairs(value) do
        assert(type(k)=="number" and k>=1 and k%1==0 and k<=#value, label.." must be a JSON array")
        count=count+1
    end
    assert(count==#value, label.." must be a dense JSON array")
    return value
end

local function component_evidence(bom, matches)
    local records, index, unassigned = {}, {}, {}
    local function index_id(kind, value, n)
        if type(value)=="string" and value~="" then
            local key=kind..":"..value
            index[key]=index[key] or {}
            index[key][n]=true
        end
    end
    for _, c in ipairs(bom.components) do
        local declared={version=c.version,purl=c.purl,cpe=c.cpe}
        local identified=type(c.version)=="string" and c.version~="" and
            ((type(c.purl)=="string" and c.purl~="") or (type(c.cpe)=="string" and c.cpe~=""))
        local n=#records+1
        records[n]={ref=c["bom-ref"],name=c.name,declared=declared,
            identity=identified and "versioned-identifier" or "unidentified",
            status=identified and "no-match-returned" or "unidentified",matches=json.mark_as_array({})}
        -- Only exact identifiers establish correspondence. Names alone are ambiguous.
        index_id("ref",c["bom-ref"],n)
        index_id("purl",c.purl,n)
        index_id("cpe",c.cpe,n)
    end
    for _, m in ipairs(matches) do
        assert(type(m)=="table" and type(m.artifact)=="table" and type(m.vulnerability)=="table"
            and type(m.vulnerability.id)=="string" and m.vulnerability.id~="",
            "Invalid Grype match record")
        local a=m.artifact
        local candidates={}
        local function consider(kind, value)
            if type(value)=="string" then
                for n in pairs(index[kind..":"..value] or {}) do candidates[n]=true end
            end
        end
        consider("ref",a.id)
        consider("purl",a.purl)
        if type(a.cpes)=="table" then
            for _, cpe in ipairs(a.cpes) do consider("cpe",cpe) end
        end
        local found, count = nil, 0
        for n in pairs(candidates) do
            local v=records[n].declared.version
            if not v or not a.version or v==a.version then found=n; count=count+1 end
        end
        local entry={id=m.vulnerability.id,severity=m.vulnerability.severity,artifact_id=a.id}
        if count==1 then
            local r=records[found]
            r.status="matched"
            r.matches[#r.matches+1]=entry
        else
            entry.reason=count==0 and "no-exact-identity" or "ambiguous-identity"
            unassigned[#unassigned+1]=entry
        end
    end
    return {components=json.mark_as_array(records),unassigned_matches=json.mark_as_array(unassigned),
        interpretation="No match returned is not a clean bill of health. Only exact identifiers are linked."}
end

local function scan(file, out, opts)
    assert(file and os.isfile(file), "--sbom must point to a generated CycloneDX file")
    file=path.absolute(file)
    local floor=opts["fail-on"] and severity[opts["fail-on"]]
    assert(not opts["fail-on"] or floor, "Severity must be negligible, low, medium, high, or critical")
    local validation,bom,validator_tool=validator(file,opts)
    local total, identified=0,0
    for _,component in ipairs(bom.components or {}) do
        total=total+1
        if component.version and (component.purl or component.cpe) then identified=identified+1 end
    end
    local status={status="scanner-error",validation=validation,sbom_sha256=hash.sha256(file),
        component_identifiers={total=total,versioned_with_purl_or_cpe=identified,other=total-identified},
        database_auto_update=false,external_sources=false,fail_on=opts["fail-on"]}
    status.validator=validator_tool
    local status_path=path.join(out,"scan-evidence.json")
    save(status_path,status)
    local env=scanner_environment(opts)
    local grype=opts.grype or "grype"
    local tool=tool_identity(grype)
    status.grype=tool
    grype=tool.path or grype
    local config=path.join(out,"grype-config.json")
    save(config,{ignore=json.mark_as_array({})})
    status.config_sha256=hash.sha256(config)
    status.grype_version=os.iorunv(grype,{"version"},{envs=env})
    tool.version=status.grype_version
    local raw_status=os.iorunv(grype,{"--config",config,"db","status","-o","json"},{envs=env})
    local db=assert(json.decode(raw_status))
    assert(db.valid==true and type(db.built)=="string" and type(db.path)=="string" and os.isfile(db.path),
           "A valid cached Grype database is required")
    local db_hash=hash.sha256(db.path)
    status.database={built=db.built,schema=db.schemaVersion,source=db.from,sha256=db_hash}
    save(status_path,status)

    local report=path.join(out,"vulnerabilities.grype.json")
    os.vrunv(grype,{"--config",config,"sbom:"..file,"-o","json","--file",report},{envs=env})
    assert(hash.sha256(db.path)==db_hash and hash.sha256(file)==status.sbom_sha256
           and hash.sha256(config)==status.config_sha256,
           "Input changed during scanning. Repeat with stable scan inputs")
    local result=document(report)
    assert(type(result.descriptor)=="table" and
           result.descriptor.name=="grype", "Grype did not produce a result document")
    json_array(result.matches,"Grype matches")
    if result.ignoredMatches then
        assert(#json_array(result.ignoredMatches,"Grype ignoredMatches")==0,
            "Grype reported suppressed matches. Review the raw report and repeat without suppressions")
    end
    check_tool(tool)
    local component_report=component_evidence(bom,result.matches)
    local counts={negligible=0,low=0,medium=0,high=0,critical=0,unknown=0}
    local blocked=false
    for _,match in ipairs(result.matches) do
        local score=match.vulnerability and match.vulnerability.severity
        local key=type(score)=="string" and score:lower() or "unknown"
        if not severity[key] then key="unknown" end
        counts[key]=counts[key]+1
        if floor and (not severity[key] or severity[key]>=floor) then blocked=true end
    end
    status.status=blocked and "policy-blocked" or "complete"
    status.matches=#result.matches
    status.severity=counts
    status.report_sha256=hash.sha256(report)
    local component_file=path.join(out,"component-scan-evidence.json")
    save(component_file,component_report)
    status.component_evidence_sha256=hash.sha256(component_file)
    save(status_path,status)
    print("Grype matches "..status.matches.." ("..status.status..")")
    assert(not blocked,"Vulnerability severity policy blocked this artifact; see "..status_path)
end

function main(command,...)
    if not command or command=="help" or command=="--help" then print(help); return end
    local opts=parse({...})
    if command=="validate" then
        assert(opts.sbom, "--sbom is required")
        print("Validated CycloneDX ("..validator(path.absolute(opts.sbom),opts)..")")
    elseif command=="generate" or command=="run" then
        local out=directory(opts.out)
        local file=generate(out,opts)
        if command=="run" then scan(file,out,opts) end
    elseif command=="scan" then
        scan(opts.sbom,directory(opts.out),opts)
    elseif command=="review" then
        local sbom, ledger = snapshot_file(opts.sbom), snapshot_file(opts.advisories)
        local validation,bom,tool = validator(sbom.path,opts)
        local review = import("advisories", {rootdir=base}).bind(bom,sbom.sha256,document(ledger.path))
        assert(hash.sha256(sbom.path)==sbom.sha256 and hash.sha256(ledger.path)==ledger.sha256,
            "Advisory review input changed during validation")
        review.ledger_sha256=ledger.sha256
        review.validation=validation
        review.validator=tool
        local output=path.join(directory(opts.out),"advisory-review.json")
        save(output,review)
        print("Advisory assessments " .. #review.assessments .. " written to " .. output)
    else
        raise("Unknown command "..command)
    end
end
