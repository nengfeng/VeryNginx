-- -*- coding: utf-8 -*-
-- @Date    : 2026-12-23
-- @Disc    : Filesystem helpers with lfs -> ffi -> shell fallbacks.
--
-- nginx workers run with umask 0, so io.open(path, "w") creates 0666 files.
-- The runtime contract is 0640 for JSON state (0600 for secrets) and 0644
-- for read-only data such as the GeoIP mmdb. These helpers let callers set
-- the mode explicitly even when lua-filesystem (lfs) is not installed for
-- the worker's LuaJIT (only the Lua 5.3 lfs.so exists on some hosts).

local _M = {}

local ffi_ok, ffi = pcall(require, "ffi")
if ffi_ok then
    pcall(ffi.cdef, [[
        int mkdir(const char *pathname, unsigned int mode);
        int chmod(const char *pathname, unsigned int mode);
    ]])
end

local function quote_shell(s)
    return "'" .. tostring(s):gsub("'", "'\\''") .. "'"
end

-- chmod(path, mode_number) -> ok, err
-- mode_number is decimal (e.g. 416 = 0640, 420 = 0644, 448 = 0700).
function _M.chmod(path, mode)
    if type(path) ~= "string" or path == "" then
        return false, "empty_path"
    end
    mode = mode or 416

    local lfs_ok, lfs = pcall(require, "lfs")
    if lfs_ok and lfs.chmod then
        local ok, err = pcall(lfs.chmod, path, mode)
        if ok then return true end
        return false, tostring(err)
    end

    if ffi_ok then
        if ffi.C.chmod(path, mode) == 0 then
            return true
        end
    end

    -- Last resort: shell. Paths come from config/install roots; quote safely.
    local cmd = "chmod " .. string.format("%o", mode) .. " " .. quote_shell(path)
    local rc = os.execute(cmd)
    if rc == 0 or rc == true then
        return true
    end
    return false, "chmod_failed"
end

-- mkdir_p(path, mode_number) -> ok, err
-- Creates every missing component, sets mode on each created directory.
function _M.mkdir_p(path, mode)
    if type(path) ~= "string" or path == "" then
        return true
    end
    path = path:gsub("/+$", "")
    if path == "" then return true end
    mode = mode or 493  -- 0755

    local lfs_ok, lfs = pcall(require, "lfs")

    -- Collect missing ancestors (deepest first, then create root-down).
    local parts = {}
    local current = path
    while current and current ~= "" and current ~= "/" do
        local exists = false
        if lfs_ok and lfs.attributes then
            exists = (lfs.attributes(current, "mode") == "directory")
        end
        if exists then break end
        parts[#parts + 1] = current
        current = current:match("^(.*)/[^/]*$")
    end

    for i = #parts, 1, -1 do
        local d = parts[i]
        local ok
        if lfs_ok and lfs.mkdir then
            ok = pcall(lfs.mkdir, d)
        elseif ffi_ok then
            -- EEXIST is fine: another worker may have created it.
            ok = (ffi.C.mkdir(d, mode) == 0)
            if not ok then ok = true end
        else
            local rc = os.execute("mkdir -p -- " .. quote_shell(d))
            ok = (rc == 0 or rc == true)
        end
        if ok then
            _M.chmod(d, mode)
        end
    end
    return true
end

return _M