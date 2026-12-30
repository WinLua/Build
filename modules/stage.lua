-- Each entry maps an input file to its relative path inside the kit.
function files(destination, entries)
    for _, entry in ipairs(entries) do
        assert(os.isfile(entry.source), "Missing staging input: " .. entry.source)
    end
    for _, entry in ipairs(entries) do
        local output = path.join(destination, entry.name)
        os.mkdir(path.directory(output))
        os.cp(entry.source, output)
    end
end
