local json = import("core.base.json")

local dispositions = {
    ["affected-version"] = true,
    ["affected-configuration"] = true,
    ["not-affected"] = true,
    ["needs-review"] = true,
}

local function required_string(value, label)
    assert(type(value) == "string" and value:match("%S"), "Missing " .. label)
end

local function source_revision(component)
    for _, property in ipairs(component.properties or {}) do
        if property.name == "source:commit" then
            return property.value
        end
    end
end

function bind(bom, digest, input)
    assert(input.sbom_sha256 == digest, "Advisory ledger SHA-256 does not identify this SBOM")
    required_string(input.reviewed_at_utc, "reviewed_at_utc")
    assert(input.reviewed_at_utc:match("^%d%d%d%d%-%d%d%-%d%dT%d%d:%d%d:%d%dZ$"),
        "Use an ISO 8601 UTC timestamp for reviewed_at_utc")
    required_string(input.coverage, "advisory review coverage")
    assert(type(input.assessments) == "table" and #input.assessments > 0, "Advisory assessments required")
    for index in pairs(input.assessments) do
        assert(type(index) == "number" and index >= 1 and index % 1 == 0 and index <= #input.assessments,
            "Advisory assessments must be an array")
    end
    local components, seen = {}, {}
    for _, component in ipairs(bom.components) do
        components[component["bom-ref"]] = component
    end
    local counts, assessments = {}, {}
    for _, assessment in ipairs(input.assessments) do
        assert(type(assessment) == "table", "Invalid advisory assessment")
        local ref = assessment.component_ref
        local component = assert(components[ref], "Unknown advisory component reference: " .. tostring(ref))
        local revision = source_revision(component)
        assert((assessment.version or assessment.source_revision) and
            assessment.version == component.version and assessment.source_revision == revision,
            "Advisory identity differs from the SBOM: " .. ref)
        required_string(assessment.id, "advisory ID")
        required_string(assessment.source_url, "advisory source URL")
        assert(assessment.source_url:match("^https://[^/%s]+/[^%s]+$"), "Use a direct HTTPS advisory URL")
        assert(dispositions[assessment.disposition], "Unknown advisory disposition")
        required_string(assessment.rationale, "advisory rationale")
        local key = ref .. "\0" .. assessment.id
        assert(not seen[key], "Duplicate assessment for " .. ref .. " and " .. assessment.id)
        seen[key] = true
        counts[assessment.disposition] = (counts[assessment.disposition] or 0) + 1
        assessments[#assessments + 1] = {
            component_ref = ref, component_name = component.name,
            version = assessment.version, source_revision = assessment.source_revision,
            id = assessment.id, source_url = assessment.source_url,
            disposition = assessment.disposition, rationale = assessment.rationale,
        }
    end
    table.sort(assessments, function(a, b)
        if a.component_ref == b.component_ref then return a.id < b.id end
        return a.component_ref < b.component_ref
    end)
    return {
        sbom_sha256 = digest, reviewed_at_utc = input.reviewed_at_utc,
        coverage = input.coverage, dispositions = counts,
        assessments = json.mark_as_array(assessments),
    }
end
