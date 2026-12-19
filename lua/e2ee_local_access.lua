--
-- e2ee_local_access.lua - who may talk to the local listener
--
-- Host allowlist: a request whose Host is not one of this proxy's names is
-- refused (403). This stops a web page from reaching the proxy through DNS
-- rebinding. The names are localhost, 127.0.0.1 and [::1] plus PROXY_HOSTNAMES,
-- written by entrypoint.sh to conf/generated/hostnames.
--
-- CORS: off unless CORS_ALLOW_ORIGINS is set to a comma-separated list of
-- origins (for example "http://localhost:3000") or to "*". Any CORS header an
-- upstream sends is removed, so only this configuration decides.
--

local _M = {}

local allowed_hosts = {}
local cors_any = false
local cors_origins = {}

local function json_refusal(status, message)
    ngx.status = status
    ngx.header.content_type = "application/json"
    ngx.say(require("cjson.safe").encode({
        error = { message = message, type = "proxy_error" },
    }))
    return ngx.exit(status)
end

--- Load the accepted names and the CORS setting (init_by_lua, master process).
function _M.init(hostnames_path)
    hostnames_path = hostnames_path or (ngx.config.prefix() .. "conf/generated/hostnames")
    allowed_hosts = {}
    local f = io.open(hostnames_path, "r")
    if f then
        for line in f:lines() do
            local name = line:match("^%s*(.-)%s*$"):lower()
            if name ~= "" then
                allowed_hosts[name] = true
            end
        end
        f:close()
    else
        allowed_hosts = { ["localhost"] = true, ["127.0.0.1"] = true, ["[::1]"] = true }
    end

    cors_any = false
    cors_origins = {}
    local setting = os.getenv("CORS_ALLOW_ORIGINS") or ""
    for origin in setting:gmatch("[^,%s]+") do
        if origin == "*" then
            cors_any = true
        else
            cors_origins[origin:lower():gsub("/+$", "")] = true
        end
    end
end

local function allowed_origin(origin)
    -- A repeated Origin header arrives as a table: never allowed.
    if type(origin) ~= "string" or origin == "" then
        return nil
    end
    if cors_any then
        return "*"
    end
    if cors_origins[origin:lower()] then
        return origin
    end
    return nil
end

--- Access phase: Host allowlist and CORS preflight.
function _M.check()
    local host = (ngx.var.host or ""):lower()
    if not allowed_hosts[host] then
        return json_refusal(403, "Host '" .. host .. "' is not one of this proxy's names; "
            .. "add it to PROXY_HOSTNAMES to allow it")
    end

    if ngx.req.get_method() == "OPTIONS" then
        local headers = ngx.req.get_headers()
        local origin = allowed_origin(headers["Origin"])
        if not origin then
            return json_refusal(403, "cross-origin requests are not enabled "
                .. "(see CORS_ALLOW_ORIGINS)")
        end
        ngx.ctx.cors_origin = origin
        ngx.ctx.cors_preflight = headers["Access-Control-Request-Headers"]
        ngx.status = 204
        return ngx.exit(204)
    end
end

--- Header filter: no content sniffing; X-E2EE-Key on an E2E answer ("attested"
-- or "unverified", set by lua/e2ee_handler.lua); drop every upstream CORS
-- header; add ours for an allowed origin.
function _M.header_filter()
    ngx.header["X-Content-Type-Options"] = "nosniff"
    if ngx.ctx.e2ee_key and ngx.status == 200 then
        ngx.header["X-E2EE-Key"] = ngx.ctx.e2ee_key
    end
    for _, name in ipairs({
        "Access-Control-Allow-Origin", "Access-Control-Allow-Methods",
        "Access-Control-Allow-Headers", "Access-Control-Allow-Credentials",
        "Access-Control-Expose-Headers", "Access-Control-Max-Age",
    }) do
        ngx.header[name] = nil
    end

    local origin = ngx.ctx.cors_origin or allowed_origin(ngx.req.get_headers()["Origin"])
    if not origin then
        return
    end
    ngx.header["Access-Control-Allow-Origin"] = origin
    if origin ~= "*" then
        ngx.header["Vary"] = "Origin"
    end
    if ngx.req.get_method() == "OPTIONS" then
        ngx.header["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        local requested = ngx.ctx.cors_preflight
        if type(requested) == "table" then
            requested = table.concat(requested, ", ")
        end
        if requested and requested ~= "" then
            ngx.header["Access-Control-Allow-Headers"] = requested
        end
        ngx.header["Access-Control-Max-Age"] = "600"
        ngx.header["Content-Length"] = "0"
    end
end

return _M
