local json = import("core.base.json")

local function must_fail(run)
    local completed = false
    try {function() run(); completed = true end, catch {function() end}}
    assert(not completed, "Expected review rejection")
end

function main(root)
    assert(root and not os.exists(root), "Pass a new directory for disposable test data")
    root = path.absolute(root)
    os.mkdir(root)
    local cli = path.join(os.scriptdir(), "..", "main.lua")
    local artifact = path.join(root, "artifact.bin")
    local receipt = path.join(root, "receipt.json")
    local manifest = path.join(root, "manifest.json")
    local ledger_path = path.join(root, "ledger.json")
    local generated = path.join(root, "generation")
    local sbom = path.join(generated, "artifact.cdx.json")
    io.writefile(artifact, "advisory review fixture")
    assert(json.savefile(receipt, {target = "fixture", platform = "test", mode = "test",
        artifact = "artifact.bin", sha256 = hash.sha256(artifact)}))
    assert(json.savefile(manifest, {name = "fixture", coverage = "Synthetic review fixture",
        components = {{type = "library", name = "sample", version = "1.2.3", ["bom-ref"] = "fixture:sample",
            properties = {{name = "source:commit", value = "example-revision"}}}}}))
    os.vrunv(os.programfile(), {"lua", cli, "generate", "--artifact", artifact, "--receipt", receipt,
        "--manifest", manifest, "--out", generated})

    local ledger = {
        sbom_sha256 = hash.sha256(sbom), reviewed_at_utc = "2026-12-01T00:00:00Z", coverage = "Synthetic",
        assessments = {{component_ref = "fixture:sample", version = "1.2.3", source_revision = "example-revision",
            id = "SYNTHETIC-1", disposition = "needs-review", source_url = "https://example.com/advisories/1",
            rationale = "Exercise independent advisory evidence"}},
    }
    local function review(name)
        assert(json.savefile(ledger_path, ledger))
        local out = path.join(root, name)
        os.vrunv(os.programfile(), {"lua", cli, "review", "--sbom", sbom, "--advisories", ledger_path, "--out", out})
        return assert(json.loadfile(path.join(out, "advisory-review.json")))
    end
    local result = review("valid")
    assert(result.dispositions["needs-review"] == 1 and result.ledger_sha256 == hash.sha256(ledger_path))
    assert(result.assessments[1].component_name == "sample")
    ledger.assessments[1].source_revision = "different-revision"
    must_fail(function() review("wrong-revision") end)
    ledger.assessments[1].source_revision = "example-revision"
    ledger.assessments[2] = ledger.assessments[1]
    must_fail(function() review("duplicate") end)
    ledger.assessments[2] = nil
    ledger.sbom_sha256 = string.rep("0", 64)
    must_fail(function() review("wrong-sbom") end)
    print("PASS advisory review binding and rejection checks")
end
