-- -*- coding: utf-8 -*-
-- core.fs: mkdir_p / chmod with lfs -> ffi -> shell fallbacks.

local lfs = require "lfs"
local fs = require "core.fs"

describe("core.fs", function()
    local base

    setup(function()
        base = os.tmpname()
        os.remove(base)
    end)

    teardown(function()
        os.execute("rm -rf " .. base)
    end)

    it("mkdir_p creates nested directories with the requested mode", function()
        local dir = base .. "/a/b/c"
        assert.is_true(fs.mkdir_p(dir, 493))  -- 0755
        local attr = lfs.attributes(dir)
        assert.are.same("directory", attr.mode)
        assert.are.same("rwxr-xr-x", attr.permissions)
    end)

    it("chmod sets 0640 even though nginx runs with umask 0", function()
        local file = base .. "/x/y/f.txt"
        assert.is_true(fs.mkdir_p(base .. "/x/y", 493))
        local f = assert(io.open(file, "w"))
        f:write("x")
        f:close()
        assert.is_true(fs.chmod(file, 416))  -- 0640
        assert.are.same("rw-r-----", lfs.attributes(file).permissions)
    end)

    it("mkdir_p falls back to ffi when lfs is unavailable", function()
        local saved_loaded = package.loaded.lfs
        local saved_preload = package.preload.lfs
        package.loaded.lfs = nil
        package.preload.lfs = function() error("lfs disabled for test") end

        local dir = base .. "/fallback/a/b"
        local ok = fs.mkdir_p(dir, 493)

        package.loaded.lfs = saved_loaded
        package.preload.lfs = saved_preload

        assert.is_true(ok)
        assert.are.same("directory", lfs.attributes(dir).mode)
    end)

    it("chmod falls back to ffi when lfs is unavailable", function()
        local file = base .. "/fb.txt"
        local f = assert(io.open(file, "w"))
        f:write("x")
        f:close()

        local saved_loaded = package.loaded.lfs
        local saved_preload = package.preload.lfs
        package.loaded.lfs = nil
        package.preload.lfs = function() error("lfs disabled for test") end
        local ok = fs.chmod(file, 416)
        package.loaded.lfs = saved_loaded
        package.preload.lfs = saved_preload

        assert.is_true(ok)
        assert.are.same("rw-r-----", lfs.attributes(file).permissions)
    end)
end)