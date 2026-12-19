--
-- e2ee_config.lua - upstream configuration
--
--   CHUTES_API_BASE       instance listing and /e2e/invoke   (https://api.chutes.ai)
--   CHUTES_MODELS_BASE    the model list, /v1/models         (https://llm.chutes.ai)
--
-- Each is scheme://host[:port] with no path. Plain http:// is accepted only for
-- the loopback addresses 127.0.0.1 and [::1] (a local test server; not the name
-- localhost, which the proxy's resolver would look up in DNS): the API key
-- travels in these requests. load() runs in init_by_lua, so a bad value stops
-- the proxy at start.
--

local _M = {}

local DEFAULTS = {
    api = "https://api.chutes.ai",
    models = "https://llm.chutes.ai",
}

local LOOPBACK = { ["127.0.0.1"] = true, ["[::1]"] = true }

local values = {}

--- scheme://host[:port] parsed; nil and a message when the value is not one.
local function parse(name, value)
    if type(value) ~= "string" then
        return nil, name .. " is not set"
    end
    value = value:gsub("/+$", "")
    local scheme, host, port = value:match("^(https?)://([%w%.%-]+):?(%d*)$")
    if not scheme then
        scheme, host, port = value:match("^(https?)://(%[[%x:]+%]):?(%d*)$")
    end
    if not scheme then
        return nil, name .. " must be http(s)://host[:port] with no path"
    end
    host = host:lower()
    if scheme == "http" and not LOOPBACK[host] then
        return nil, name .. ": plain http:// is accepted only for 127.0.0.1 or [::1]"
    end
    if port ~= "" and (tonumber(port) < 1 or tonumber(port) > 65535) then
        return nil, name .. ": invalid port " .. port
    end
    return scheme .. "://" .. host .. (port ~= "" and (":" .. port) or "")
end

local function setting(name)
    local value = os.getenv(name)
    if value == "" then
        return nil
    end
    return value
end

--- Read and check the variables; raises on a bad value.
function _M.load()
    local api, err = parse("CHUTES_API_BASE", setting("CHUTES_API_BASE") or DEFAULTS.api)
    if not api then error(err, 0) end
    local models
    models, err = parse("CHUTES_MODELS_BASE", setting("CHUTES_MODELS_BASE") or DEFAULTS.models)
    if not models then error(err, 0) end
    values = { api = api, models = models }
    return values
end

function _M.api_base()
    return values.api or _M.load().api
end

function _M.models_base()
    return values.models or _M.load().models
end

_M._parse = parse

return _M
