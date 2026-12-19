--
-- e2ee_text.lua - text from the relay, made safe to show or log
--
--   utf8(s, max_bytes)  valid UTF-8 (each invalid byte becomes U+FFFD), cut to at
--                       most max_bytes on a character boundary: for messages
--                       that go into the proxy's JSON errors
--   log(s, max_bytes)   printable ASCII only: control characters, bytes from 0x7f
--                       and the backslash are written as \xNN, so text from the
--                       relay cannot start a log line of its own
--

local _M = {}

local REPLACEMENT = "\239\191\189"

function _M.utf8(s, max_bytes)
    s = tostring(s or "")
    if not s:find("[\128-\255]") then
        return max_bytes and s:sub(1, max_bytes) or s
    end
    local out, size, i, len = {}, 0, 1, #s
    while i <= len do
        local b = s:byte(i)
        local width
        if b < 0x80 then
            width = 1
        elseif b >= 0xC2 and b <= 0xDF then
            width = 2
        elseif b >= 0xE0 and b <= 0xEF then
            width = 3
        elseif b >= 0xF0 and b <= 0xF4 then
            width = 4
        end
        local ok = width ~= nil and i + width - 1 <= len
        if ok and width > 1 then
            -- RFC 3629: the second byte's range depends on the first (no overlong
            -- forms, no surrogates, nothing above U+10FFFF).
            local lo, hi = 0x80, 0xBF
            if b == 0xE0 then lo = 0xA0
            elseif b == 0xED then hi = 0x9F
            elseif b == 0xF0 then lo = 0x90
            elseif b == 0xF4 then hi = 0x8F
            end
            local second = s:byte(i + 1)
            ok = second >= lo and second <= hi
            for k = 2, width - 1 do
                local c = s:byte(i + k)
                if c < 0x80 or c > 0xBF then
                    ok = false
                end
            end
        end
        local piece
        if ok then
            piece = s:sub(i, i + width - 1)
            i = i + width
        else
            piece = REPLACEMENT
            i = i + 1
        end
        if max_bytes and size + #piece > max_bytes then
            break
        end
        out[#out + 1] = piece
        size = size + #piece
    end
    return table.concat(out)
end

local function escape(c)
    return string.format("\\x%02x", c:byte())
end

function _M.log(s, max_bytes)
    if type(s) ~= "string" then
        s = tostring(s)
    end
    if max_bytes and #s > max_bytes then
        s = s:sub(1, max_bytes) .. "..."
    end
    return (s:gsub("[%z\1-\31\127-\255\\]", escape))
end

return _M
