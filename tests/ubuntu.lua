-- Run from a clean Ubuntu account using Infra's "run" command.
local revision = "d65a5e39a445a8a0f838794a18107f4f8d19ec8c"
local job = [[
set -eu
export PATH="$HOME/.local/share/winlua/current:$PATH"
export GIT_TERMINAL_PROMPT=0
export CI_COMMIT_SHA=REVISION
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
git clone --quiet https://github.com/WinLua/Build.git "$work/Build"
cd "$work/Build"
git checkout --quiet --detach "$CI_COMMIT_SHA"
xmake lua tests/platform.lua
xmake wlbuild-check
cat build/receipts/linux-*/release/cpu-smoke.json
]]
local ok, _, status = os.execute("bash -c '" .. job:gsub("REVISION", revision):gsub("'", "'\\''") .. "'")
if not ok then os.exit(status or 1) end
