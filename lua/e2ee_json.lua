--
-- e2ee_json.lua - edit the top-level members of a JSON object without
-- re-encoding it
--
-- Re-encoding JSON in Lua changes it: integers beyond 2^53 and some doubles
-- lose digits, and empty arrays can become objects. The proxy only needs to
-- set or drop top-level members (a request's "stream", an event's "usage"),
-- so it edits the text: every other byte stays as the client or the instance
-- wrote it. The input must already be valid JSON (callers decode it first);
-- anything this scanner does not understand returns nil.
--

local _M = {}

local function skip_ws(s, i)
    while true do
        local b = s:byte(i)
        if b ~= 32 and b ~= 9 and b ~= 10 and b ~= 13 then
            return i
        end
        i = i + 1
    end
end

-- s:byte(i) is the opening quote; returns the position after the closing one.
local function skip_string(s, i)
    i = i + 1
    while true do
        local b = s:byte(i)
        if not b then
            return nil
        end
        if b == 92 then          -- backslash: skip the escaped byte
            i = i + 2
        elseif b == 34 then
            return i + 1
        else
            i = i + 1
        end
    end
end

local function skip_value(s, i)
    local b = s:byte(i)
    if b == 34 then
        return skip_string(s, i)
    end
    if b == 123 or b == 91 then  -- { [
        local depth = 0
        while true do
            b = s:byte(i)
            if not b then
                return nil
            end
            if b == 34 then
                i = skip_string(s, i)
                if not i then
                    return nil
                end
            else
                if b == 123 or b == 91 then
                    depth = depth + 1
                elseif b == 125 or b == 93 then
                    depth = depth - 1
                    if depth == 0 then
                        return i + 1
                    end
                end
                i = i + 1
            end
        end
    end
    local j = i               -- number, true, false, null
    while true do
        b = s:byte(j)
        if not b or b == 44 or b == 125 or b == 93 or b == 32 or b == 9 or b == 10 or b == 13 then
            break
        end
        j = j + 1
    end
    if j == i then
        return nil
    end
    return j
end

--- The top-level members of a JSON object text: a list of {key (as written,
-- without quotes), first (the key's quote), value_first, last (the value's last
-- byte)}, or nil when the text is not an object this scanner understands.
function _M.members(s)
    if type(s) ~= "string" then
        return nil
    end
    local i = skip_ws(s, 1)
    if s:byte(i) ~= 123 then
        return nil
    end
    i = skip_ws(s, i + 1)
    local out = {}
    if s:byte(i) == 125 then
        return out
    end
    while true do
        if s:byte(i) ~= 34 then
            return nil
        end
        local key_end = skip_string(s, i)
        if not key_end then
            return nil
        end
        local key = s:sub(i + 1, key_end - 2)
        local j = skip_ws(s, key_end)
        if s:byte(j) ~= 58 then  -- :
            return nil
        end
        j = skip_ws(s, j + 1)
        local value_end = skip_value(s, j)
        if not value_end then
            return nil
        end
        out[#out + 1] = { key = key, first = i, value_first = j, last = value_end - 1 }
        i = skip_ws(s, value_end)
        local b = s:byte(i)
        if b == 125 then
            if skip_ws(s, i + 1) <= #s then
                return nil  -- bytes after the object
            end
            return out
        end
        if b ~= 44 then
            return nil
        end
        i = skip_ws(s, i + 1)
    end
end

--- The object text with top-level members changed: changes[key] is the new
-- value's JSON text, or false to drop the member. A key in changes that the
-- object lacks is not added. Returns nil when the text is not understood.
function _M.rewrite(s, changes)
    local members = _M.members(s)
    if not members then
        return nil
    end
    local parts = {}
    for _, member in ipairs(members) do
        local change = changes[member.key]
        if change == nil then
            parts[#parts + 1] = s:sub(member.first, member.last)
        elseif change ~= false then
            parts[#parts + 1] = s:sub(member.first, member.value_first - 1) .. change
        end
    end
    return "{" .. table.concat(parts, ",") .. "}"
end

-- ------------------------------------------------------------------ validation

local MAX_DEPTH = 512

local function is_digit(b)
    return b ~= nil and b >= 48 and b <= 57
end

-- s:byte(i) is the opening quote; the position after the closing one, or nil
-- (a raw control character, a bad escape or no end).
local function strict_string(s, i)
    i = i + 1
    while true do
        local j = s:find('[%z\1-\31"\\]', i)
        if not j then
            return nil
        end
        local b = s:byte(j)
        if b == 34 then
            return j + 1
        end
        if b ~= 92 then
            return nil  -- a control character
        end
        local e = s:byte(j + 1)
        if e == 117 then  -- \uXXXX
            if not s:sub(j + 2, j + 5):match("^%x%x%x%x$") then
                return nil
            end
            i = j + 6
        elseif e == 34 or e == 92 or e == 47 or e == 98 or e == 102 or e == 110
                or e == 114 or e == 116 then
            i = j + 2
        else
            return nil
        end
    end
end

local function strict_number(s, i)
    if s:byte(i) == 45 then i = i + 1 end           -- -
    local b = s:byte(i)
    if b == 48 then                                  -- 0
        i = i + 1
    elseif is_digit(b) then
        repeat i = i + 1 until not is_digit(s:byte(i))
    else
        return nil
    end
    if s:byte(i) == 46 then                          -- .
        i = i + 1
        if not is_digit(s:byte(i)) then return nil end
        repeat i = i + 1 until not is_digit(s:byte(i))
    end
    b = s:byte(i)
    if b == 101 or b == 69 then                      -- e E
        i = i + 1
        b = s:byte(i)
        if b == 43 or b == 45 then i = i + 1 end
        if not is_digit(s:byte(i)) then return nil end
        repeat i = i + 1 until not is_digit(s:byte(i))
    end
    return i
end

local function strict_value(s, i, depth)
    i = skip_ws(s, i)
    local b = s:byte(i)
    if b == 34 then
        return strict_string(s, i)
    end
    if b == 123 or b == 91 then
        if depth >= MAX_DEPTH then
            return nil
        end
        local close = b == 123 and 125 or 93
        i = skip_ws(s, i + 1)
        if s:byte(i) == close then
            return i + 1
        end
        while true do
            if b == 123 then
                if s:byte(i) ~= 34 then return nil end
                i = strict_string(s, i)
                if not i then return nil end
                i = skip_ws(s, i)
                if s:byte(i) ~= 58 then return nil end
                i = i + 1
            end
            i = strict_value(s, i, depth + 1)
            if not i then return nil end
            i = skip_ws(s, i)
            local c = s:byte(i)
            if c == close then
                return i + 1
            end
            if c ~= 44 then return nil end
            i = skip_ws(s, i + 1)
        end
    end
    for _, word in ipairs({ "true", "false", "null" }) do
        if s:sub(i, i + #word - 1) == word then
            return i + #word
        end
    end
    return strict_number(s, i)
end

--- Whether s is exactly one JSON value as RFC 8259 defines it (no raw control
-- characters in strings, no NaN, Infinity, hexadecimal or "1." numbers),
-- nested at most 512 deep. UTF-8 is not checked here.
function _M.valid(s)
    if type(s) ~= "string" then
        return false
    end
    local i = strict_value(s, 1, 0)
    return i ~= nil and skip_ws(s, i) == #s + 1
end

return _M
