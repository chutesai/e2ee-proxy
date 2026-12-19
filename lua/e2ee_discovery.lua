--
-- e2ee_discovery.lua - Model resolution, instance choice and nonce management
--
--   resolve_chute_id(model, api_key)   -> chute_id   (a name or a chute UUID; the
--                                         pin file decides when E2EE_PINS is set)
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
-- it. Caches are module-level (one worker). Upstream calls use lua-resty-http
-- through lua/e2ee_http.lua (every answer read with a size limit).
--
-- What the API sends is checked before use: a model's chute_id and an
-- instance's instance_id must be UUIDs and its nonces short tokens (they go
-- into URLs and request headers); other entries are skipped.
--

local cjson = require("cjson.safe")
local semaphore = require("ngx.semaphore")
local config = require("e2ee_config")
local verifier = require("e2ee_verifier")
local upstream = require("e2ee_http")
local text = require("e2ee_text")
local pins = require("e2ee_pins")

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
-- One listing fetch at a time per cache key: { [cache key] = semaphore }. A lock
-- nobody holds or waits for is removed.
local listing_locks = {}
local LISTING_WAIT_SECONDS = 40
local MAX_NONCE_TTL = 60
-- Expired listings are removed at most this often.
local SWEEP_SECONDS = 60
local last_sweep = 0

-- The most read of an instance listing and of the model list.
local MAX_LISTING_BYTES = 1024 * 1024
local MAX_MODEL_LIST_BYTES = 16 * 1024 * 1024
local MAX_NONCE_LENGTH = 128

-- The instances each chute's requests used last, most recent first:
-- { [chute_id] = { instance_id, ... } }
local recent = {}
local MAX_RECENT = 3

local MLKEM_PK_BYTES = 1184

-- The API lists a random sample of at most this many instances: a shorter
-- listing is the chute's whole eligible set at that moment.
local LISTING_SAMPLE_SIZE = 5
-- A full sample none of whose instances verified may have missed one that
-- would: it is listed again, at most once per this many seconds.
local UNVERIFIED_RELIST_SECONDS = 5

local allow_non_confidential = os.getenv("ALLOW_NON_CONFIDENTIAL") == "true"

--- Check if a string looks like a UUID
local function is_uuid(s)
    if type(s) ~= "string" or #s ~= 36 then return false end
    return s:match("^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$") ~= nil
end
_M.is_uuid = is_uuid

--- Fetch models list from API
local function fetch_model_map(api_key)
    local res, err = upstream.get(config.models_base() .. "/v1/models",
                                  { ["Authorization"] = "Bearer " .. api_key },
                                  10000, MAX_MODEL_LIST_BYTES)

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
        if type(model) == "table" and type(model.id) == "string" and is_uuid(model.chute_id) then
            map[model.id] = {
                chute_id = model.chute_id:lower(),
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
            .. "E2EE requires confidential compute to guarantee privacy.", 404
    end
    return entry.chute_id, nil, nil, entry.confidential
end

--- Resolve a model name, or a chute UUID, to a chute_id.
-- A UUID goes through the same model list and confidential-compute check as a
-- name (looked up by chute_id). A model missing from the cached list triggers
-- one fresh fetch, at most every MISS_REFRESH_SECONDS.
-- @return chute_id, nil, nil, confidential (boolean); or nil, error message, HTTP status
local MISS_REFRESH_SECONDS = 10
local last_miss_refresh = 0

function _M.resolve_chute_id(model, api_key)
    -- With a pin file (E2EE_PINS) the file decides, and the API's model list is
    -- not asked.
    if pins.enabled() then
        local pinned = pins.lookup(model)
        if not pinned then
            return nil, "model '" .. model .. "' is not in the pin file (E2EE_PINS)", 404
        end
        return pinned.chute_id, nil, nil, true
    end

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
                return model:lower(), nil, nil, false
            end
            return nil, "chute '" .. model .. "' is not a known confidential compute (TEE) model. "
                .. "E2EE requires confidential compute to guarantee privacy.", 404
        end
        return nil, "model '" .. model .. "' not found", 404
    end
    return check_confidential(model, entry)
end

local function usable_nonce(nonce)
    return type(nonce) == "string" and #nonce > 0 and #nonce <= MAX_NONCE_LENGTH
        and not nonce:find("[^A-Za-z0-9_%.%-]")
end

--- An instance entry the proxy can use: a UUID instance_id, a key of 1184 bytes,
-- nonces that are short tokens (letters, digits, "_", "-", ".").
local function usable_instance(inst)
    if type(inst) ~= "table" or not is_uuid(inst.instance_id)
            or type(inst.e2e_pubkey) ~= "string" or type(inst.nonces) ~= "table" then
        return nil
    end
    local key = ngx.decode_base64(inst.e2e_pubkey)
    if not key or #key ~= MLKEM_PK_BYTES then
        return nil
    end
    local nonces = {}
    for _, nonce in ipairs(inst.nonces) do
        if usable_nonce(nonce) then
            nonces[#nonces + 1] = nonce
        end
    end
    inst.nonces = nonces
    return inst
end

--- Fetch instances and nonces for a chute
local function fetch_instances(chute_id, api_key)
    local res, err = upstream.get(config.api_base() .. "/e2e/instances/" .. chute_id, {
        ["Authorization"] = "Bearer " .. api_key,
        ["Cache-Control"] = "no-cache, no-store",
    }, 30000, MAX_LISTING_BYTES)

    if not res then
        return nil, "instance discovery failed: " .. (err or "unknown")
    end

    if res.status ~= 200 then
        return nil, "instance discovery returned " .. res.status .. ": "
            .. text.utf8(res.body, 200)
    end

    local data = cjson.decode(res.body)
    if type(data) ~= "table" or type(data.instances) ~= "table" then
        return nil, "invalid instance discovery response: " .. text.utf8(res.body, 200)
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

--- Remove expired listings (at most every SWEEP_SECONDS).
local function sweep()
    local now = ngx.now()
    if now < last_sweep + SWEEP_SECONDS then
        return
    end
    last_sweep = now
    for key, cached in pairs(nonce_cache) do
        if now >= cached.expires_at then
            nonce_cache[key] = nil
        end
    end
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
        config_id = inst.config_id,
        version = inst.version,
    }, nonce
end

--- The listed instances to try, in order: the recent instances that are listed
-- and have nonces left (most recent first), then the rest of the listing.
-- @param fresh  the listing was just fetched: move rather than list again
-- @return the candidates and the listing; or nil when a fresh listing is needed
local function candidates(key, chute_id, fresh)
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
    local out, seen = {}, {}
    for rank, id in ipairs(recent[chute_id] or {}) do
        local inst = by_id[id]
        if inst then
            if #inst.nonces > 0 then
                out[#out + 1] = inst
                seen[id] = true
            elseif rank == 1 and not fresh then
                -- Stay on it: list again rather than move.
                nonce_cache[key] = nil
                return nil
            end
        end
    end
    for _, inst in ipairs(cached.instances) do
        if not seen[inst.instance_id] and #inst.nonces > 0 then
            out[#out + 1] = inst
        end
    end
    if #out == 0 then
        nonce_cache[key] = nil
        return nil
    end
    return out, cached
end

--- Take a nonce of the first candidate whose key may be used (verified, unless
-- the posture is "unverified").
-- @return instance_info, nonce; or nil, "refresh"; or nil, "refused", whether
--         an answer made no decision ("clock" when one was the clock code),
--         the listing
local function take_nonce(key, chute_id, api_key, mode, fresh)
    local list, listing = candidates(key, chute_id, fresh)
    if not list then
        return nil, "refresh"
    end
    local undecided = false
    local clock = false
    for _, inst in ipairs(list) do
        local usable, code, cached = true, "ok", false
        if mode == "verify" then
            usable, code, cached = verifier.verify(chute_id, inst, api_key)
        end
        if usable then
            -- While the verifier answered, other requests may have used the
            -- nonces, or the listing may have expired.
            if #inst.nonces == 0 or ngx.now() >= listing.expires_at then
                return nil, "refresh"
            end
            return take_from(chute_id, inst)
        end
        if code == "timeout" and not cached then
            -- The verifier just ran out of time; asking about more instances in
            -- this request would only add waits of the same length.
            return nil, "refused", true, listing
        end
        if verifier.undecided(code) then
            undecided = true
        end
        if code == "clock" then
            clock = true
        end
    end
    return nil, "refused", clock and "clock" or undecided, listing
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

local function refusal(chute_id, undecided)
    if undecided == "clock" then
        return "the attestation of the instances of chute " .. chute_id
            .. " could not be checked because this machine's clock is behind NVIDIA's "
            .. "attestation service; set the system clock and try again",
            "model_attestation_unavailable"
    end
    if undecided then
        return "the attestation of the instances of chute " .. chute_id
            .. " could not be checked; try again", "model_attestation_unavailable"
    end
    return "no listed instance of chute " .. chute_id .. " has an attested E2E key",
        "model_attestation_failed"
end

--- Get an instance and nonce for a chute
-- @param chute_id  Chute UUID
-- @param api_key   API key
-- @param mode      e2ee_verifier.mode(): "verify", "unverified" or "refuse"
-- @return instance_info {instance_id, e2e_pubkey, config_id, version}, nonce;
--         or nil, nil, error message, error type (model_attestation_* or nil)
function _M.get_nonce(chute_id, api_key, mode)
    if mode == "refuse" then
        -- Listing would only issue nonces for keys that can never be used.
        return nil, nil, "no attestation verifier is configured (E2EE_VERIFIER_SOCKET)",
            "model_attestation_unavailable"
    end
    local key = cache_key(chute_id, api_key)

    local inst, nonce, undecided, listing = take_nonce(key, chute_id, api_key, mode)
    if inst then
        return inst, nonce
    end
    if nonce == "refused" then
        -- A listing shorter than the sample is the whole eligible set: answer from it
        -- until it expires. A full sample is listed again, at most every few seconds.
        if #listing.instances < LISTING_SAMPLE_SIZE
                or ngx.now() < listing.listed_at + UNVERIFIED_RELIST_SECONDS then
            local message, kind = refusal(chute_id, undecided)
            return nil, nil, message, kind
        end
        if nonce_cache[key] == listing then
            nonce_cache[key] = nil
        end
    end

    -- One listing fetch per (chute, key) at a time; the verifier runs outside the lock.
    for _ = 1, 2 do
        local lock = listing_locks[key]
        if not lock then
            lock = semaphore.new(1)
            listing_locks[key] = lock
        end
        local ok, err = lock:wait(LISTING_WAIT_SECONDS)
        if not ok then
            return nil, nil, "instance listing did not complete: " .. (err or "unknown")
        end
        local fetched = false
        local cached = nonce_cache[key]
        if not cached or ngx.now() >= cached.expires_at then
            cached, err = fetch_instances(chute_id, api_key)
            if cached then
                cached.listed_at = ngx.now()
                nonce_cache[key] = cached
                fetched = true
            end
        end
        lock:post(1)
        if lock:count() == 1 and listing_locks[key] == lock then
            listing_locks[key] = nil  -- nobody holds or waits for it
        end
        sweep()
        if not cached then
            return nil, nil, err
        end

        inst, nonce, undecided = take_nonce(key, chute_id, api_key, mode, fetched)
        if inst then
            return inst, nonce
        end
        if nonce == "refused" then
            local message, kind = refusal(chute_id, undecided)
            return nil, nil, message, kind
        end
        -- "refresh": another request's listing ran out meanwhile; list once more.
    end
    return nil, nil, "no nonces available for chute " .. chute_id
end

--- The instance requests for a chute currently stay on (tests and logs).
function _M.preferred_instance(chute_id)
    return (recent[chute_id] or {})[1]
end

--- The number of listing locks and cached listings (tests).
function _M._sizes()
    local locks, listings = 0, 0
    for _ in pairs(listing_locks) do locks = locks + 1 end
    for _ in pairs(nonce_cache) do listings = listings + 1 end
    return locks, listings
end

return _M
