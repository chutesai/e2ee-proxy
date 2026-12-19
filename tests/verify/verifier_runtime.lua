-- Runtime checks of the verified-keys gate (lua/e2ee_verifier.lua and its use in
-- lua/e2ee_discovery.lua and lua/e2ee_handler.lua), under `resty`, with a fake
-- clock and environment, a stubbed HTTP client for the API, and the e2e-verifier
-- socket server (tests/sidecar/scripted_sidecar.py) for the verifier.
--
--   resty -I lua -I third_party/lua-resty-http/lib tests/verify/verifier_runtime.lua \
--       <scratch dir> <verifier socket> <verdict script path>
--
-- tests/verify/test_verifier_runtime.py runs it. E2EE_NATIVE_LIB names libe2ee.so.

local scratch, socket_path, script_path = arg[1], arg[2], arg[3]
assert(scratch and socket_path and script_path, "usage: <scratch> <socket> <script>")

local cjson = require("cjson.safe")
local failures, passes = 0, 0
local function check(name, cond, detail)
    if cond then
        passes = passes + 1
        print("ok   " .. name)
    else
        failures = failures + 1
        print("FAIL " .. name .. (detail ~= nil and (": " .. tostring(detail)) or ""))
    end
end

-- Fake clock and environment, applied before each fresh module load.
local real_now = ngx.now
local clock = nil
ngx.now = function() return clock or real_now() end
local env = {}
local real_getenv = os.getenv
os.getenv = function(name)
    if env[name] ~= nil then return env[name] end
    if name:match("^E2EE_") and name ~= "E2EE_NATIVE_LIB" or name == "ALLOW_NON_CONFIDENTIAL"
            or name:match("^CHUTES_") then
        return nil
    end
    return real_getenv(name)
end
local function fresh(module, set_env)
    env = set_env or {}
    package.loaded[module] = nil
    return require(module)
end
local function write(path, text)
    local f = assert(io.open(path, "wb")); f:write(text); f:close()
end
local function script(verdicts)
    write(script_path, cjson.encode(verdicts))
end

local CHUTE = "6a4c2d8e-1b3f-4c5d-8e9f-0a1b2c3d4e5f"
local OTHER_CHUTE = "7b5d3e9f-2c4a-4d6e-9fa0-1b2c3d4e5f60"
local INST = "9f8e7d6c-5b4a-4321-8765-0fedcba98760"
local OTHER = "9f8e7d6c-5b4a-4321-8765-0fedcba98761"
-- A canonical base64 text of 1184 bytes carrying "+" and "/" (query encoding).
local KEY = ngx.encode_base64(string.rep("\251\255\190", 394) .. "\1\2")
local OTHER_KEY = ngx.encode_base64(string.rep("\1", 1184))
local function inst(id, key)
    return { instance_id = id, e2e_pubkey = key or KEY, config_id = "cfg-1", version = "v1",
             nonces = { id .. "-n1", id .. "-n2" } }
end

-- 1. The ISO-8601 parser against Python's values.
local vk = fresh("e2ee_verifier", {})
for iso, want in pairs({
    ["2026-09-26T12:05:00Z"] = 1790424300, ["2026-09-26T12:15:00.123Z"] = 1790424900,
    ["2024-02-29T23:59:59Z"] = 1709251199, ["2000-03-01T00:00:00Z"] = 951868800,
    ["1970-01-01T00:00:00Z"] = 0, ["2100-12-31T23:59:59Z"] = 4133980799,
}) do
    check("iso_to_epoch " .. iso, vk._iso_to_epoch(iso) == want, vk._iso_to_epoch(iso))
end
check("iso_to_epoch refuses an offset", vk._iso_to_epoch("2026-09-26T12:05:00+00:00") == nil)
check("iso_to_epoch refuses month 13", vk._iso_to_epoch("2026-13-01T00:00:00Z") == nil)

-- 2. Postures.
vk = fresh("e2ee_verifier", {})
check("no verifier, no escape: refuse", vk.mode(true) == "refuse" and vk.refuses_everything())
vk = fresh("e2ee_verifier", { E2EE_ALLOW_UNVERIFIED_KEYS = "true" })
check("escape: unverified", vk.mode(true) == "unverified" and not vk.refuses_everything())
vk = fresh("e2ee_verifier", { ALLOW_NON_CONFIDENTIAL = "true" })
check("ALLOW_NON_CONFIDENTIAL: unverified for a plain model only",
      vk.mode(false) == "unverified" and vk.mode(true) == "refuse"
      and not vk.refuses_everything())
vk = fresh("e2ee_verifier", { E2EE_VERIFIER_SOCKET = socket_path })
check("a verifier: verify", vk.mode(true) == "verify" and vk.mode(false) == "verify")
vk = fresh("e2ee_verifier", { E2EE_VERIFIER_SOCKET = "" })
check("an empty socket setting is no verifier", vk.mode(true) == "refuse")

-- 3. The verifier over its socket.
script({ verdicts = { [CHUTE .. "|" .. INST] = "ok" }, keys = { [CHUTE .. "|" .. INST] = KEY } })
clock = nil
vk = fresh("e2ee_verifier", { E2EE_VERIFIER_SOCKET = socket_path })
local ok, code = vk.verify(CHUTE, inst(INST), "cpk_x")
check("verifier: the scripted triple passes", ok == true and code == "ok", code)
ok, code = vk.verify(CHUTE, inst(INST), "cpk_x")
check("verifier: the second answer is cached", ok == true)
check("verifier: re-check passes for the same key", vk.recheck(CHUTE, inst(INST)))
check("verifier: re-check fails for another key", not vk.recheck(CHUTE, inst(INST, OTHER_KEY)))
-- Expiry: a pass lasts until its valid_until (900 s here).
local t0 = real_now()
clock = t0 + 890
check("verifier: the pass holds before valid_until", vk.recheck(CHUTE, inst(INST)))
clock = t0 + 905
check("verifier: the pass ends at valid_until", not vk.recheck(CHUTE, inst(INST)))
clock = nil

local changed = inst(INST); changed.config_id = "cfg-2"
check("verifier: re-check fails for another config_id", not vk.recheck(CHUTE, changed))
ok, code = vk.verify(OTHER_CHUTE, inst(INST), "cpk_x")
check("verifier: the same instance for another chute is refused", ok == false, code)
ok, code = vk.verify(CHUTE, inst(OTHER), "cpk_x")
check("verifier: another instance is refused", ok == false and code == "not_listed", code)
ok, code = vk.verify(CHUTE, inst(INST, OTHER_KEY), "cpk_x")
check("verifier: another key is refused", ok == false and code == "key_binding", code)
check("verifier: a refusal is not a pass on re-check", not vk.recheck(CHUTE, inst(INST, OTHER_KEY)))
ok, code = vk.verify(CHUTE, { instance_id = INST }, "cpk_x")
check("verifier: a listing entry without a key is refused", ok == false and code == "bad_request")

script({ default = "measurement" })
vk = fresh("e2ee_verifier", { E2EE_VERIFIER_SOCKET = socket_path })
ok = vk.verify(CHUTE, inst(OTHER), nil)
script({ verdicts = { [CHUTE .. "|" .. OTHER] = "ok" } })
ok = vk.verify(CHUTE, inst(OTHER), nil)
check("verifier: a refusal is cached in the worker", ok == false)
-- (the verifier keeps its own refusal for 60 s; this server runs with --refusal-seconds 1)
ngx.sleep(1.2)
clock = real_now() + 6
ok = vk.verify(CHUTE, inst(OTHER), nil)
check("verifier: asked again after the worker's refusal time", ok == true)
clock = nil

vk = fresh("e2ee_verifier", { E2EE_VERIFIER_SOCKET = scratch .. "/no-such.sock" })
ok, code = vk.verify(CHUTE, inst(INST), nil)
check("verifier: unreachable is unavailable", ok == false and code == "unavailable", code)
check("verifier: unavailable is undecided", vk.undecided("unavailable") and vk.undecided("timeout")
      and not vk.undecided("key_binding"))

-- 4. Discovery with a stubbed API (counts listings).
local calls = { models = 0, listings = 0 }
local listing_body
local models_body = cjson.encode({ data = {
    { id = "tee-model", chute_id = CHUTE, confidential_compute = true },
    { id = "plain-model", chute_id = "11111111-2222-3333-4444-555555555555",
      confidential_compute = false },
} })
local real_upstream = require("e2ee_http")
-- The API is stubbed; the verifier's socket client stays real.
local stub_upstream = setmetatable({
    get = function(url)
        if url:find("/v1/models", 1, true) then
            calls.models = calls.models + 1
            return { status = 200, body = models_body }
        end
        calls.listings = calls.listings + 1
        return { status = 200, body = listing_body() }
    end,
}, { __index = real_upstream })
local function load_discovery(set_env)
    fresh("e2ee_config", set_env)
    package.loaded["e2ee_http"] = real_upstream
    fresh("e2ee_verifier", set_env)
    package.loaded["e2ee_http"] = stub_upstream
    return fresh("e2ee_discovery", set_env)
end
local function listing(...)
    local list = { ... }
    return function() return cjson.encode({ instances = list, nonce_expires_in = 55 }) end
end

-- Fresh instance ids: the verifier server keeps its answers between sections.
local GOOD, BAD, NONE = "cccccccc-0000-0000-0000-000000000000",
    "bbbbbbbb-0000-0000-0000-000000000000", "dddddddd-0000-0000-0000-000000000000"
script({ verdicts = { [CHUTE .. "|" .. GOOD] = "ok" } })
local disc = load_discovery({ E2EE_VERIFIER_SOCKET = socket_path })
listing_body = listing(inst(BAD), inst(GOOD))
local got, nonce, err, kind = disc.get_nonce(CHUTE, "k", "verify")
check("discovery: an unverified instance is skipped, the verified one chosen",
      got and got.instance_id == GOOD and nonce == GOOD .. "-n1",
      tostring(got and got.instance_id) .. " " .. tostring(nonce) .. " " .. tostring(err))
check("discovery: the chosen entry carries config_id and version",
      got and got.config_id == "cfg-1" and got.version == "v1")
local locks, listings = disc._sizes()
check("discovery: an idle listing lock is removed", locks == 0 and listings == 1, locks)
clock = real_now() + 120
listing_body = listing(inst(GOOD))
disc.get_nonce(OTHER_CHUTE, "k", "verify")
locks, listings = disc._sizes()
check("discovery: expired listings are swept", locks == 0 and listings == 1, listings)
clock = nil

disc = load_discovery({})
calls.listings = 0
got, nonce, err, kind = disc.get_nonce(CHUTE, "k", "refuse")
check("discovery: the refuse posture lists nothing",
      got == nil and calls.listings == 0 and kind == "model_attestation_unavailable", err)

script({ default = "measurement" })
clock = t0
disc = load_discovery({ E2EE_VERIFIER_SOCKET = socket_path })
listing_body = listing(inst(NONE))
calls.listings = 0
got, nonce, err, kind = disc.get_nonce(CHUTE, "k", "verify")
check("discovery: no verified instance is a refusal",
      got == nil and kind == "model_attestation_failed"
      and err == "no listed instance of chute " .. CHUTE .. " has an attested E2E key", err)
clock = t0 + 30
got = disc.get_nonce(CHUTE, "k", "verify")
check("discovery: a short unverified listing is not listed again within its lifetime",
      got == nil and calls.listings == 1, calls.listings)
clock = t0 + 60
disc.get_nonce(CHUTE, "k", "verify")
check("discovery: listed again after the nonce lifetime", calls.listings == 2, calls.listings)

clock = t0
disc = load_discovery({ E2EE_VERIFIER_SOCKET = socket_path })
local five = {}
for i = 1, 5 do five[i] = inst(string.format("%08d-0000-0000-0000-000000000000", i)) end
listing_body = listing(unpack(five))
calls.listings = 0
disc.get_nonce(CHUTE, "k", "verify")
clock = t0 + 3
disc.get_nonce(CHUTE, "k", "verify")
check("discovery: a full unverified sample is not listed again within 5 s",
      calls.listings == 1, calls.listings)
clock = t0 + 6
disc.get_nonce(CHUTE, "k", "verify")
check("discovery: a full unverified sample is listed again after 5 s",
      calls.listings == 2, calls.listings)
clock = nil

script({ default = "unavailable" })
disc = load_discovery({ E2EE_VERIFIER_SOCKET = socket_path })
listing_body = listing(inst("aaaaaaaa-0000-0000-0000-000000000000"))
got, nonce, err, kind = disc.get_nonce(CHUTE, "k", "verify")
check("discovery: an undecided verifier is model_attestation_unavailable",
      got == nil and kind == "model_attestation_unavailable", kind)

disc = load_discovery({ E2EE_ALLOW_UNVERIFIED_KEYS = "true" })
listing_body = listing(inst(OTHER))
got = disc.get_nonce(CHUTE, "k", "unverified")
check("discovery: the unverified posture takes the listed key", got and got.instance_id == OTHER)

-- UUID models pass the confidential gate.
disc = load_discovery({ E2EE_VERIFIER_SOCKET = socket_path })
local cid, rerr, _, confidential = disc.resolve_chute_id(CHUTE, "k")
check("uuid: a confidential chute resolves, marked confidential", cid == CHUTE and confidential)
cid = disc.resolve_chute_id("11111111-2222-3333-4444-555555555555", "k")
check("uuid: a plain chute is refused", cid == nil)
cid, rerr = disc.resolve_chute_id("99999999-2222-3333-4444-555555555555", "k")
check("uuid: an unknown chute is refused", cid == nil and rerr:find("not a known") ~= nil, rerr)
disc = load_discovery({ E2EE_VERIFIER_SOCKET = socket_path, ALLOW_NON_CONFIDENTIAL = "true" })
cid, rerr, _, confidential = disc.resolve_chute_id("99999999-2222-3333-4444-555555555555", "k")
check("uuid: with ALLOW_NON_CONFIDENTIAL an unknown chute passes, not confidential",
      cid == "99999999-2222-3333-4444-555555555555" and confidential == false)

-- 5. The handler's re-check refuses with a fixed body (no verifier reason).
script({ default = "key_binding" })
package.loaded["e2ee_http"] = real_upstream
fresh("e2ee_config", { E2EE_VERIFIER_SOCKET = socket_path })
fresh("e2ee_verifier", { E2EE_VERIFIER_SOCKET = socket_path })
local released = {}
package.loaded["e2ee_discovery"] = {
    resolve_chute_id = function() return CHUTE, nil, nil, true end,
    get_nonce = function() return { instance_id = OTHER, e2e_pubkey = KEY }, "n" end,
    invalidate_nonces = function() end,
    release_instance = function(_, id) released[#released + 1] = id end,
}
package.loaded["e2ee_handler"] = nil
local handler = require("e2ee_handler")
local body, herr = handler.e2ee_round_trip("k", "tee-model", "{}", false, "/v1/chat/completions")
check("handler: an instance without a pass is refused with a fixed 503",
      body == nil and herr.status == 503 and herr.type == "model_attestation_failed"
      and herr.message == "no listed instance of chute " .. CHUTE .. " has an attested E2E key",
      herr and herr.message)
check("handler: the refused instance is released, on every attempt",
      #released == 3 and released[1] == OTHER, #released)
package.loaded["e2ee_discovery"] = nil

print(string.format("%d passed, %d failed", passes, failures))
if failures > 0 then os.exit(1) end
