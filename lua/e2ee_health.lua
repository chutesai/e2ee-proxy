--
-- e2ee_health.lua - GET /health: {"status": "ok"} and the posture the proxy runs
-- with, so a client can check it:
--
--   version                  the proxy's version (the image's E2EE_PROXY_VERSION;
--                            null outside the image)
--   posture                  "verify" (only attested E2E keys), "unverified"
--                            (E2EE_ALLOW_UNVERIFIED_KEYS) or "refuse" (no verifier)
--   non_confidential_models  "refused", or "unverified" (ALLOW_NON_CONFIDENTIAL)
--   verifier                 which one ("bundled" or "configured"), whether it
--                            answers, and its own settings from its /v1/health:
--                            chutes_attest (version), profile, measurements
--                            ("live" or "file:<name>"), measurements_sha256 (the
--                            bundled verifier's measurement file; null for live),
--                            gpu, require_workload_binding, pin_image_digests,
--                            evidence_base
--   pins                     the pin file (E2EE_PINS): name, sha256, models,
--                            image_digests; null without one
--   stream_mode              "stream" or "buffered"
--

local cjson = require("cjson.safe")
local verifier = require("e2ee_verifier")
local pins = require("e2ee_pins")

local _M = {}

local FROM_VERIFIER = { "chutes_attest", "profile", "measurements", "gpu",
                        "require_workload_binding", "pin_image_digests", "evidence_base" }

local function setting(name)
    local value = os.getenv(name)
    if value == nil or value == "" then
        return nil
    end
    return value
end

function _M.document()
    local doc = {
        status = "ok",
        version = setting("E2EE_PROXY_VERSION") or cjson.null,
        posture = verifier.mode(true),
        non_confidential_models = verifier.mode(false) == "unverified" and "unverified" or "refused",
        verifier = cjson.null,
        pins = pins.summary() or cjson.null,
        stream_mode = setting("E2EE_STREAM_MODE") or "stream",
    }
    if verifier.configured() then
        local about = {
            kind = setting("E2EE_VERIFIER_KIND") or "configured",
            measurements_sha256 = setting("E2EE_MEASUREMENTS_SHA256") or cjson.null,
        }
        local health = verifier.health()
        about.reachable = health ~= nil
        for _, name in ipairs(FROM_VERIFIER) do
            local value = health and health[name]
            if type(value) == "string" or type(value) == "boolean" or type(value) == "number" then
                about[name] = value
            else
                about[name] = cjson.null
            end
        end
        doc.verifier = about
    end
    return doc
end

function _M.handle()
    ngx.header.content_type = "application/json"
    ngx.header["Cache-Control"] = "no-store"
    ngx.say(cjson.encode(_M.document()))
end

return _M
