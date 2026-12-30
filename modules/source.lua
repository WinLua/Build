local archive = import("utils.archive")
local http = import("net.http")

-- Prepare a checksum-pinned archive with one top-level source directory.
function prepare(spec)
    local destination = spec.destination
    local stamp = path.join(destination, ".lab-sha256")
    local marker = path.join(destination, spec.marker)
    if os.isdir(destination) or os.isfile(destination) then
        assert(os.isfile(stamp) and io.readfile(stamp):trim() == spec.sha256 and os.isfile(marker),
               "Unrecognized source tree: " .. destination)
        return
    end

    local scratch = os.tmpfile() .. ".source"
    try {
        function()
            local unpacked = path.join(scratch, "unpacked")
            local download = path.join(scratch, "source.tar.gz")
            os.mkdir(unpacked)
            http.download(spec.url, download)
            assert(hash.sha256(download) == spec.sha256, "Source checksum mismatch: " .. spec.url)
            archive.extract(download, unpacked)
            local dirs = os.dirs(path.join(unpacked, "*"))
            assert(#dirs == 1 and os.isfile(path.join(dirs[1], spec.marker)),
                   "Unexpected source archive layout: " .. spec.url)
            io.writefile(path.join(dirs[1], ".lab-sha256"), spec.sha256 .. "\n")
            os.mkdir(path.directory(destination))
            assert(not os.exists(destination), "Source destination already exists: " .. destination)
            os.mv(dirs[1], destination)
        end,
        finally {function() os.tryrm(scratch) end}
    }
end
