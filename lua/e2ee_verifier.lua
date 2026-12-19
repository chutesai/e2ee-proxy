--
-- e2ee_verifier.lua - encrypt only to E2E keys the attestation verifier vouches for
--
-- The verifier is the chutes-attest e2e-verifier sidecar, reached over a Unix
-- socket (E2EE_VERIFIER_SOCKET) with its versioned API (chutes.e2e-verifier.v1):
--
--   GET /v1/verify?chute_id=&instance_id=&e2e_pubkey=&config_id=&version=
--       -> {"verified": bool, "code": str, "valid_until": "YYYY-MM-DDTHH:MM:SSZ", ...}
--   GET /v1/health -> {"timeout_seconds": n, ...}
--
-- A key is used only when the answer says verified with code "ok", it is the
-- key that was asked about, and valid_until has not passed. Answers are cached
-- per (chute, instance): a pass until its valid_until (at most MAX_PASS_SECONDS)
-- and only for the same key, configuration and version; a refusal for
-- REFUSAL_SECONDS. An answer that made no decision never replaces a pass.
--
-- Postures (mode()):
--   "verify"      the default: only verified keys are used
--   "refuse"      no verifier is configured and no escape is set: every E2EE
--                 request is refused before any API call
--   "unverified"  E2EE_ALLOW_UNVERIFIED_KEYS=true, or (deprecated)
--                 ALLOW_NON_CONFIDENTIAL=true for a model that is not listed as
--                 confidential: keys are used without attestation, with a WARN
--                 per request
--
-- Image pins (E2EE_PINS with image_digests for the chute): a pass counts only
-- when the answer's layout is "bound" and its workload (what the quote binds)
-- names this chute and one of the pinned digests (codes image_unreported: no
-- bound image, workload_chute: another chute's, image_not_pinned: another
-- image).
--
-- A pass is logged with the GPUs NVIDIA's verdict covers ("gpu" in the answer:
-- attested of the measurement row's count).
--

local http = require("resty.http")
local cjson = require("cjson.safe")
local upstream = require("e2ee_http")
local pins = require("e2ee_pins")

local _M = {}

local API_VERSION = "chutes.e2e-verifier.v1"
local REFUSAL_SECONDS = 5
local MAX_PASS_SECONDS = 900
local DEFAULT_WAIT_SECONDS = 32
local MAX_WAIT_SECONDS = 180
local HEALTH_RETRY_SECONDS = 10
local MAX_ENTRIES = 2048
local MAX_ANSWER_BYTES = 1024 * 1024

-- The codes the verifier answers with; "unavailable", "timeout" and "clock" (this
-- machine's clock is behind NVIDIA's attestation service) mean that no decision
-- was made (anything not "ok" is not verified).
local UNDECIDED = { unavailable = true, timeout = true, clock = true }

local function setting(name)
    local value = os.getenv(name)
    if value == "" then
        return nil
    end
    return value
end

local SOCKET = setting("E2EE_VERIFIER_SOCKET")
local ALLOW_UNVERIFIED = os.getenv("E2EE_ALLOW_UNVERIFIED_KEYS") == "true"
local ALLOW_NON_CONFIDENTIAL = os.getenv("ALLOW_NON_CONFIDENTIAL") == "true"

-- { [chute_id .. "|" .. instance_id] = {key, config_id, version, verified, code,
--   valid_until, expires} }
local cache = {}
local cache_size = 0

local wait_seconds = nil
local health_checked_at = -math.huge
local unreported_logged = false
local clock_logged_at = -math.huge

-- The verifier's /v1/health, for the proxy's /health: an answer is kept
-- HEALTH_CACHE_SECONDS, a failure HEALTH_FAILURE_SECONDS.
local HEALTH_CACHE_SECONDS = 30
local HEALTH_FAILURE_SECONDS = 5
local HEALTH_TIMEOUT_SECONDS = 2
local health_doc, health_doc_at, health_err = nil, -math.huge, nil

--- ISO-8601 UTC ("YYYY-MM-DDTHH:MM:SS[.fff]Z") to Unix seconds; nil if malformed.
local function iso_to_epoch(value)
    if type(value) ~= "string" then
        return nil
    end
    value = value:gsub("%.%d+Z$", "Z")
    local y, mo, d, h, mi, s = value:match(
        "^(%d%d%d%d)%-(%d%d)%-(%d%d)T(%d%d):(%d%d):(%d%d)Z$")
    if not y then
        return nil
    end
    y, mo, d = tonumber(y), tonumber(mo), tonumber(d)
    h, mi, s = tonumber(h), tonumber(mi), tonumber(s)
    if mo < 1 or mo > 12 or d < 1 or d > 31 or h > 23 or mi > 59 or s > 60 then
        return nil
    end
    -- Days from the civil date (proleptic Gregorian), independent of the local zone.
    if mo <= 2 then
        y = y - 1
    end
    local era = math.floor(y / 400)
    local yoe = y - era * 400
    local mp = (mo + 9) % 12
    local doy = math.floor((153 * mp + 2) / 5) + d - 1
    local doe = yoe * 365 + math.floor(yoe / 4) - math.floor(yoe / 100) + doy
    local days = era * 146097 + doe - 719468
    return days * 86400 + h * 3600 + mi * 60 + s
end
_M._iso_to_epoch = iso_to_epoch

--- The posture for a model (module header).
function _M.mode(confidential)
    if ALLOW_UNVERIFIED then
        return "unverified"
    end
    if ALLOW_NON_CONFIDENTIAL and not confidential then
        return "unverified"
    end
    if not SOCKET then
        return "refuse"
    end
    return "verify"
end

--- Whether a verifier socket is configured.
function _M.configured()
    return SOCKET ~= nil
end

--- True when every E2EE request is refused whatever the model (no verifier and
-- no escape): the proxy then answers before any API call.
function _M.refuses_everything()
    return _M.mode(true) == "refuse" and _M.mode(false) == "refuse"
end

local function request(path, query, headers, timeout_seconds)
    local httpc = http.new()
    httpc:set_timeout(math.floor(timeout_seconds * 1000))
    local ok, err = httpc:connect("unix:" .. SOCKET)
    if not ok then
        return nil, "verifier unreachable: " .. (err or "unknown")
    end
    local res
    res, err = httpc:request({
        method = "GET",
        path = path,
        query = query,
        headers = headers,
    })
    if not res then
        httpc:close()
        return nil, "verifier request failed: " .. (err or "unknown")
    end
    local body
    body, err = upstream.read_body(res, MAX_ANSWER_BYTES)
    httpc:close()
    if not body then
        return nil, "verifier answer unreadable: " .. (err or "unknown")
    end
    local doc = cjson.decode(body)
    if type(doc) ~= "table" or doc.api ~= API_VERSION then
        return nil, "the verifier's answer is not " .. API_VERSION
    end
    return doc, nil, res.status
end

--- The verifier's own /v1/health answer (cached), or nil and an error.
function _M.health()
    if not SOCKET then
        return nil, "no verifier is configured"
    end
    local age = ngx.now() - health_doc_at
    if (health_doc and age < HEALTH_CACHE_SECONDS)
            or (not health_doc and age < HEALTH_FAILURE_SECONDS) then
        return health_doc, health_err
    end
    local doc, err = request("/v1/health", nil, { ["Host"] = "localhost" },
                             HEALTH_TIMEOUT_SECONDS)
    health_doc, health_doc_at, health_err = doc, ngx.now(), err
    return doc, err
end

--- How long to wait for the verifier: its own timeout plus 2 s (from /v1/health).
local function wait()
    if wait_seconds then
        return wait_seconds
    end
    if ngx.now() - health_checked_at >= HEALTH_RETRY_SECONDS then
        health_checked_at = ngx.now()
        local doc = request("/v1/health", nil, { ["Host"] = "localhost" }, 5)
        local timeout = doc and tonumber(doc.timeout_seconds)
        if timeout and timeout > 0 then
            wait_seconds = math.min(timeout + 2, MAX_WAIT_SECONDS)
            return wait_seconds
        end
    end
    return DEFAULT_WAIT_SECONDS
end

local function remember(slot, entry)
    if not cache[slot] then
        cache_size = cache_size + 1
    end
    cache[slot] = entry
    if cache_size > MAX_ENTRIES then
        local now = ngx.now()
        for name, value in pairs(cache) do
            if now >= value.expires then
                cache[name] = nil
                cache_size = cache_size - 1
            end
        end
        if cache_size > MAX_ENTRIES then
            cache = { [slot] = entry }
            cache_size = 1
        end
    end
end

local function cached_answer(chute_id, inst)
    local entry = cache[chute_id .. "|" .. inst.instance_id]
    if not entry or entry.key ~= inst.e2e_pubkey or entry.config_id ~= inst.config_id
            or entry.version ~= inst.version then
        return nil
    end
    if ngx.now() >= entry.expires then
        return nil
    end
    return entry
end

--- Whether the verifier vouches for this instance's listed key, for this chute.
-- @param inst     the listing entry (instance_id, e2e_pubkey, config_id, version)
-- @param api_key  the caller's API key, for evidence the verifier fetches per instance
-- @return verified (boolean), code (string), from the worker's cache (boolean)
function _M.verify(chute_id, inst, api_key)
    if type(chute_id) ~= "string" or type(inst) ~= "table"
            or type(inst.instance_id) ~= "string" or type(inst.e2e_pubkey) ~= "string" then
        return false, "bad_request"
    end
    local hit = cached_answer(chute_id, inst)
    if hit then
        return hit.verified, hit.code, true
    end
    if not SOCKET then
        return false, "unavailable"
    end

    local query = {
        chute_id = chute_id,
        instance_id = inst.instance_id,
        e2e_pubkey = inst.e2e_pubkey,
    }
    if type(inst.config_id) == "string" and inst.config_id ~= "" then
        query.config_id = inst.config_id
    end
    if type(inst.version) == "string" and inst.version ~= "" then
        query.version = inst.version
    end
    local headers = { ["Host"] = "localhost" }
    if type(api_key) == "string" and api_key ~= "" then
        headers["Authorization"] = "Bearer " .. api_key
    end

    local doc, err, status = request("/v1/verify", ngx.encode_args(query), headers, wait())
    local verified, code, valid_until = false, "unavailable", nil
    if doc and status ~= 200 then
        -- 400/404/405: the proxy and the verifier do not agree on the API.
        ngx.log(ngx.WARN, "attestation verifier answered ", status, " (",
                tostring(doc.code), ")")
    elseif doc then
        code = type(doc.code) == "string" and doc.code or "unavailable"
        valid_until = iso_to_epoch(doc.valid_until)
        verified = doc.verified == true and code == "ok"
            and valid_until ~= nil and ngx.now() < valid_until
        if not verified and code == "ok" then
            code = "unavailable"
        end
        local pinned = pins.image_digests(chute_id)
        if verified and pinned then
            -- The answer's workload is what the quote binds; null for a quote that
            -- binds none (VM images before 1.6.0). The layout is checked too, for a
            -- verifier (E2EE_VERIFIER_SOCKET) that reports a workload with an
            -- unbound layout.
            local workload = type(doc.workload) == "table" and doc.workload or nil
            local digest = workload and workload.image_digest
            if doc.layout ~= "bound" or type(digest) ~= "string" then
                verified, code = false, "image_unreported"
                if not unreported_logged then
                    unreported_logged = true
                    ngx.log(ngx.WARN, "an instance of a chute with pinned image digests ",
                            "(E2EE_PINS) has no attested image (a VM image before 1.6.0 binds ",
                            "none): such instances are not used")
                end
            elseif workload.chute_id ~= chute_id then
                verified, code = false, "workload_chute"
            elseif not pinned[digest] then
                verified, code = false, "image_not_pinned"
            end
        end
        if code == "clock" and ngx.now() - clock_logged_at >= 60 then
            clock_logged_at = ngx.now()
            ngx.log(ngx.WARN, "this machine's clock is behind NVIDIA's attestation service: ",
                    "set the system clock (for example with NTP); until then no instance ",
                    "with GPUs can be verified")
        end
    else
        ngx.log(ngx.WARN, "attestation verifier: ", err)
    end

    local now = ngx.now()
    local slot = chute_id .. "|" .. inst.instance_id
    if not verified and UNDECIDED[code] then
        -- Another request may have stored a pass for this key meanwhile; an
        -- answer without a decision does not replace it.
        local hit_now = cached_answer(chute_id, inst)
        if hit_now and hit_now.verified then
            return true, "ok"
        end
    end
    remember(slot, {
        key = inst.e2e_pubkey,
        config_id = inst.config_id,
        version = inst.version,
        verified = verified,
        code = code,
        expires = verified and math.min(valid_until, now + MAX_PASS_SECONDS)
            or (now + REFUSAL_SECONDS),
    })
    if not verified then
        ngx.log(ngx.NOTICE, "instance ", inst.instance_id, " of chute ", chute_id,
                " is not verified: ", code)
    else
        local gpu = type(doc.gpu) == "table" and doc.gpu or nil
        local attested, of = gpu and tonumber(gpu.attested), gpu and tonumber(gpu.of)
        ngx.log(ngx.NOTICE, "instance ", inst.instance_id, " of chute ", chute_id,
                " is verified",
                attested and of and (": GPUs attested " .. attested .. " of " .. of) or "")
    end
    return verified, code
end

--- Cache-only re-check right before encrypting: true only for an unexpired pass
-- for this exact key (no I/O, no yield).
function _M.recheck(chute_id, inst)
    local hit = cached_answer(chute_id, inst)
    return hit ~= nil and hit.verified == true
end

--- True for codes that made no decision (unavailable, timeout, clock).
function _M.undecided(code)
    return UNDECIDED[code] == true
end

return _M
