--
-- e2ee_http.lua - upstream reads with a size limit
--
--   read_body(res, limit[, truncate])   a lua-resty-http response's body, read in
--       pieces; more than limit bytes is an error, or with truncate the first
--       limit bytes and false (the rest is not read: close the connection)
--   get(url, headers, timeout_ms, limit)   GET with read_body(res, limit); the
--       response with .body, or nil and an error
--
-- Nothing an upstream sends is held in memory beyond its limit.
--

local http = require("resty.http")

local _M = {}

local PIECE = 65536

--- @return body, complete (boolean); or nil, error message, too_large (boolean)
function _M.read_body(res, limit, truncate)
    local declared = tonumber(res.headers and res.headers["Content-Length"])
    if declared and declared > limit and not truncate then
        return nil, "larger than " .. limit .. " bytes", true
    end
    local reader = res.body_reader
    if not reader then
        return "", true
    end
    local parts, size = {}, 0
    while true do
        local piece, err = reader(PIECE)
        if err then
            return nil, err
        end
        if not piece then
            break
        end
        if size + #piece > limit then
            if truncate then
                parts[#parts + 1] = piece:sub(1, limit - size)
                return table.concat(parts), false
            end
            return nil, "larger than " .. limit .. " bytes", true
        end
        parts[#parts + 1] = piece
        size = size + #piece
    end
    return table.concat(parts), true
end

--- GET url; certificates are verified for https.
-- @return the response (with .body); or nil, error message
function _M.get(url, headers, timeout_ms, limit)
    local httpc = http.new()
    httpc:set_timeout(timeout_ms)
    local parsed, err = httpc:parse_uri(url, false)
    if not parsed then
        return nil, err
    end
    local scheme, host, port, path, query = parsed[1], parsed[2], parsed[3], parsed[4], parsed[5]
    local ok
    ok, err = httpc:connect({
        scheme = scheme, host = host, port = port,
        ssl_server_name = host, ssl_verify = true,
    })
    if not ok then
        return nil, err
    end
    local res
    res, err = httpc:request({ method = "GET", path = path, query = query, headers = headers })
    if not res then
        httpc:close()
        return nil, err
    end
    local body
    body, err = _M.read_body(res, limit)
    if not body then
        httpc:close()
        return nil, err
    end
    httpc:set_keepalive()
    res.body = body
    return res
end

return _M
