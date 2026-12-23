-- -*- coding: utf-8 -*-
-- @Date    : 2026-12-23
-- @Disc    : Per-host rule scoping. A rule's optional `hosts` list limits it
--            to requests whose Host matches an exact hostname or a leading
--            "*.domain" wildcard. No regex / CIDR semantics: validation
--            rejects metacharacters so matching stays predictable.

local _M = {}

local function normalize(pattern)
    pattern = tostring(pattern):lower()
    if pattern:sub(1, 2) == "*." then
        return "wild", pattern:sub(3)
    end
    return "exact", pattern
end

-- matches(hosts, host) -> boolean
-- Absent/empty hosts means "all hosts".
function _M.matches(hosts, host)
    if type(hosts) ~= "table" or #hosts == 0 then return true end
    host = tostring(host or ""):lower()
    for _, pattern in ipairs(hosts) do
        local kind, value = normalize(pattern)
        if kind == "exact" then
            if value == host then return true end
        elseif #host > #value + 1
            and host:sub(-#value) == value
            and host:sub(-#value - 1, -#value - 1) == "." then
            -- require the dot before the suffix so *.example.com does NOT
            -- match badexample.com
            return true
        end
    end
    return false
end

-- validate(hosts) -> true | false, err
function _M.validate(hosts)
    if hosts == nil then return true end
    if type(hosts) ~= "table" then
        return false, "hosts must be an array of host patterns"
    end
    local count = 0
    for i, h in ipairs(hosts) do
        if type(h) ~= "string" or h == "" then
            return false, "hosts[" .. i .. "] must be a non-empty string"
        end
        if #h > 253 then
            return false, "hosts[" .. i .. "] is too long (max 253)"
        end
        local bare = h
        if bare:sub(1, 2) == "*." then bare = bare:sub(3) end
        if not bare:match("^[A-Za-z0-9._-]+$") then
            return false, "hosts[" .. i
                .. "]: only exact hostnames or *.domain allowed"
        end
        count = count + 1
    end
    if count == 0 then
        return false, "hosts must contain at least one pattern"
    end
    return true
end

return _M