function main(target)
    target = target or "cpu-smoke"
    assert(target:match("^[%w_%-]+$"), "Invalid target name")
    local program = os.programfile()
    os.execv(program, {"build", target})
    os.execv(program, {"test", target .. "/*"})
end
