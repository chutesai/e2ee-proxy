--
-- e2ee_discovery.lua - Model resolution, instance choice and nonce management
--
--   resolve_chute_id(model, api_key)   -> chute_id   (a name or a chute UUID)
--   get_nonce(chute_id, api_key)        -> instance_info, nonce
--   release_instance(chute_id, id)      -> stop preferring an instance
--
-- Instance affinity: requests for a chute stay on the instance they used last,
-- so its prefix cache keeps serving them. When that instance has used up the
-- listed nonces, a fresh listing is fetched instead of moving. The API lists a
-- random sample of at most five instances, so the last few instances used are
-- remembered and the most recent one in the sample is taken. The proxy moves
-- when none of them is listed, or after release_instance() (the handler calls
-- it when an instance is at capacity, gone or failing, or its key or answer
-- does not work).
--
-- Nonces are issued per API key, so listings are cached per (chute, key). One
-- listing per (chute, key) is fetched at a time; concurrent requests wait for
-- it. Caches are module-level (one worker). Upstream calls use lua-resty-http.
--

local http = require("resty.http")
local cjson = require("cjson.safe")
local semaphore = require("ngx.semaphore")
local config = require("e2ee_config")

local _M = {}

-- Model list cache
local model_map = nil
local model_map_fetched = 0
local model_map_expires = 0
local MODEL_MAP_TTL = 300        -- 5 minutes
local MODEL_MAP_RETRY = 30       -- after a failed refresh, use the cached list this long
local MODEL_MAP_MAX_STALE = 3600 -- never use a list older than this

-- Listings: { [chute_id .. "|" .. key id] = { instances = [...], expires_at = N } }
local nonce_cache = {}
-- One listing fetch at a time per cache key: { [cache key] = semaphore }
local listing_locks = {}
local LISTING_WAIT_SECONDS = 40
local MAX_NONCE_TTL = 60

-- The instances each chute's requests used last, most recent first:
-- { [chute_id] = { instance_id, ... } }
local recent = {}
local MAX_RECENT = 3

local MLKEM_PK_BYTES = 1184

local allow_non_confidential = os.getenv("ALLOW_NON_CONFIDENTIAL") == "true"

--- Check if a string looks like a UUID
local function is_uuid(s)
    if not s or #s ~= 36 then return false end
    return s:match("^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$") ~= nil
end

--- Fetch models list from API
local function fetch_model_map(api_key)
    local httpc = http.new()
    httpc:set_timeout(10000)

    local res, err = httpc:request_uri(config.models_base() .. "/v1/models", {
        method = "GET",
        headers = {
            ["Authorization"] = "Bearer " .. api_key,
        },
        ssl_verify = true,
    })

    if not res then
        return nil, "model list request failed: " .. (err or "unknown")
    end

    if res.status ~= 200 then
        return nil, "model list returned " .. res.status
    end

    local data = cjson.decode(res.body)
    if type(data) ~= "table" or type(data.data) ~= "table" then
        return nil, "invalid model list response"
    end

    local map = {}
    for _, model in ipairs(data.data) do
        if type(model) == "table" and type(model.id) == "string"
                and type(model.chute_id) == "string" then
            map[model.id] = {
                chute_id = model.chute_id,
                confidential = model.confidential_compute == true,
            }
        end
    end

    return map
end

--- The model map: cached, fetched, or (when a fetch fails) the cached copy for
-- MODEL_MAP_RETRY more seconds, up to MODEL_MAP_MAX_STALE after it was fetched.
-- @return map, or nil and the fetch error
local function get_model_map(api_key, force)
    local now = ngx.now()
    if model_map and now < model_map_expires and not force then
        return model_map
    end
    local map, err = fetch_model_map(api_key)
    if map then
        model_map = map
        model_map_fetched = now
        model_map_expires = now + MODEL_MAP_TTL
        return map
    end
    if model_map and now - model_map_fetched < MODEL_MAP_MAX_STALE then
        ngx.log(ngx.WARN, "model list refresh failed, using the cached list: ", err)
        model_map_expires = now + MODEL_MAP_RETRY
        return model_map
    end
    model_map = nil
    return nil, err
end

local function entry_for_chute_id(map, chute_id)
    for _, entry in pairs(map) do
        if entry.chute_id == chute_id then
            return entry
        end
    end
    return nil
end

local function check_confidential(model, entry)
    if not entry.confidential and not allow_non_confidential then
        return nil, "model '" .. model .. "' is not running in confidential compute (TEE). "
            .. "E2EE requires confidential compute to guarantee privacy. "
            .. "Set ALLOW_NON_CONFIDENTIAL=true to override.", 404
    end
    return entry.chute_id
end

--- Resolve a model name, or a chute UUID, to a chute_id.
-- A UUID goes through the same model list and confidential-compute check as a
-- name (looked up by chute_id). A model missing from the cached list triggers
-- one fresh fetch, at most every MISS_REFRESH_SECONDS.
-- @return chute_id, or nil, error message, HTTP status
local MISS_REFRESH_SECONDS = 10
local last_miss_refresh = 0

function _M.resolve_chute_id(model, api_key)
    local map, err = get_model_map(api_key)
    if not map then
        return nil, "failed to resolve model '" .. model .. "': " .. (err or "unknown"), 502
    end

    local uuid = is_uuid(model)
    local function lookup(m)
        if uuid then
            return entry_for_chute_id(m, model:lower())
        end
        return m[model]
    end

    local entry = lookup(map)
    if not entry and ngx.now() >= last_miss_refresh + MISS_REFRESH_SECONDS then
        last_miss_refresh = ngx.now()
        local fresh = get_model_map(api_key, true)
        entry = fresh and lookup(fresh)
    end

    if not entry then
        if uuid then
            if allow_non_confidential then
                return model:lower()
            end
            return nil, "chute '" .. model .. "' is not a known confidential compute (TEE) model. "
                .. "E2EE requires confidential compute to guarantee privacy. "
                .. "Set ALLOW_NON_CONFIDENTIAL=true to override.", 404
        end
        return nil, "model '" .. model .. "' not found", 404
    end
    return check_confidential(model, entry)
end

--- An instance entry the proxy can use: string id, a key of 1184 bytes, string nonces.
local function usable_instance(inst)
    if type(inst) ~= "table" or type(inst.instance_id) ~= "string"
            or type(inst.e2e_pubkey) ~= "string" or type(inst.nonces) ~= "table" then
        return nil
    end
    local key = ngx.decode_base64(inst.e2e_pubkey)
    if not key or #key ~= MLKEM_PK_BYTES then
        return nil
    end
    local nonces = {}
    for _, nonce in ipairs(inst.nonces) do
        if type(nonce) == "string" and nonce ~= "" then
            nonces[#nonces + 1] = nonce
        end
    end
    inst.nonces = nonces
    return inst
end

--- Fetch instances and nonces for a chute
local function fetch_instances(chute_id, api_key)
    local httpc = http.new()
    httpc:set_timeout(30000)

    local url = config.api_base() .. "/e2e/instances/" .. chute_id
    local res, err = httpc:request_uri(url, {
        method = "GET",
        headers = {
            ["Authorization"] = "Bearer " .. api_key,
            ["Cache-Control"] = "no-cache, no-store",
        },
        ssl_verify = true,
    })

    if not res then
        return nil, "instance discovery failed: " .. (err or "unknown")
    end

    if res.status ~= 200 then
        return nil, "instance discovery returned " .. res.status .. ": " .. (res.body or "")
    end

    local data = cjson.decode(res.body)
    if type(data) ~= "table" or type(data.instances) ~= "table" then
        return nil, "invalid instance discovery response: " .. (res.body or ""):sub(1, 200)
    end

    local ttl = tonumber(data.nonce_expires_in) or 55
    if ttl ~= ttl or ttl < 1 then
        ttl = 1
    elseif ttl > MAX_NONCE_TTL then
        ttl = MAX_NONCE_TTL
    end

    local instances = {}
    local total_nonces, skipped = 0, 0
    for _, entry in ipairs(data.instances) do
        local inst = usable_instance(entry)
        if inst then
            instances[#instances + 1] = inst
            total_nonces = total_nonces + #inst.nonces
        else
            skipped = skipped + 1
        end
    end
    if skipped > 0 then
        ngx.log(ngx.WARN, "skipped ", skipped, " malformed instance entries for chute ", chute_id)
    end
    ngx.log(ngx.INFO, "fetched ", #instances, " instances with ",
            total_nonces, " nonces (TTL=", ttl, "s) for chute ", chute_id)

    return {
        instances = instances,
        expires_at = ngx.now() + ttl,
    }
end

local function cache_key(chute_id, api_key)
    return chute_id .. "|" .. ngx.encode_base64(ngx.sha1_bin(api_key))
end

local function remember(chute_id, instance_id)
    local list = { instance_id }
    for _, id in ipairs(recent[chute_id] or {}) do
        if id ~= instance_id and #list < MAX_RECENT then
            list[#list + 1] = id
        end
    end
    recent[chute_id] = list
end

local function take_from(chute_id, inst)
    local nonce = table.remove(inst.nonces, 1)
    remember(chute_id, inst.instance_id)
    ngx.log(ngx.INFO, "take_nonce: instance=", inst.instance_id,
            " remaining=", #inst.nonces)
    return {
        instance_id = inst.instance_id,
        e2e_pubkey = inst.e2e_pubkey,
    }, nonce
end

--- Take one nonce from the cached listing.
-- @param fresh  the listing was just fetched: move rather than list again
-- @return instance_info, nonce; or nil when a fresh listing is needed
local function take_nonce(key, chute_id, fresh)
    local cached = nonce_cache[key]
    if not cached then return nil end
    if ngx.now() >= cached.expires_at then
        nonce_cache[key] = nil
        return nil
    end

    local by_id = {}
    for _, inst in ipairs(cached.instances) do
        by_id[inst.instance_id] = inst
    end
    for rank, id in ipairs(recent[chute_id] or {}) do
        local inst = by_id[id]
        if inst then
            if #inst.nonces > 0 then
                return take_from(chute_id, inst)
            end
            if rank == 1 and not fresh then
                -- Stay on it: list again rather than move.
                nonce_cache[key] = nil
                return nil
            end
        end
    end

    -- None of the recent instances is listed (or has nonces left).
    for _, inst in ipairs(cached.instances) do
        if #inst.nonces > 0 then
            return take_from(chute_id, inst)
        end
    end

    nonce_cache[key] = nil
    return nil
end

--- Invalidate the cached listing of a chute for this API key.
function _M.invalidate_nonces(chute_id, api_key)
    nonce_cache[cache_key(chute_id, api_key)] = nil
end

--- Stop preferring an instance and drop it from the cached listings.
function _M.release_instance(chute_id, instance_id)
    local list = recent[chute_id]
    if list then
        for i = #list, 1, -1 do
            if list[i] == instance_id then
                table.remove(list, i)
            end
        end
        if #list == 0 then
            recent[chute_id] = nil
        end
    end
    local prefix = chute_id .. "|"
    for key, cached in pairs(nonce_cache) do
        if key:sub(1, #prefix) == prefix then
            for i = #cached.instances, 1, -1 do
                if cached.instances[i].instance_id == instance_id then
                    table.remove(cached.instances, i)
                end
            end
        end
    end
end

--- Get an instance and nonce for a chute
-- @param chute_id  Chute UUID
-- @param api_key   API key
-- @return instance_info table {instance_id, e2e_pubkey}, nonce string
function _M.get_nonce(chute_id, api_key)
    local key = cache_key(chute_id, api_key)
    local inst, nonce = take_nonce(key, chute_id)
    if inst then
        return inst, nonce
    end

    local lock = listing_locks[key]
    if not lock then
        lock = semaphore.new(1)
        listing_locks[key] = lock
    end
    local ok, err = lock:wait(LISTING_WAIT_SECONDS)
    if not ok then
        return nil, nil, "instance listing did not complete: " .. (err or "unknown")
    end
    -- Another request may have listed the chute while this one waited.
    inst, nonce = take_nonce(key, chute_id)
    if not inst then
        local cached
        cached, err = fetch_instances(chute_id, api_key)
        if cached then
            nonce_cache[key] = cached
            inst, nonce = take_nonce(key, chute_id, true)
            err = "no nonces available for chute " .. chute_id
        end
    end
    lock:post(1)

    if not inst then
        return nil, nil, err
    end
    return inst, nonce
end

--- The instance requests for a chute currently stay on (tests and logs).
function _M.preferred_instance(chute_id)
    return (recent[chute_id] or {})[1]
end

return _M
