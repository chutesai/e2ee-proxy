--
-- e2ee_pins.lua - the user's own model -> chute (-> image) pins (E2EE_PINS)
--
-- Without a pin file the model -> chute map comes from the API's model list.
-- With E2EE_PINS=/path, the file decides instead:
--
--   {"models": {
--       "<model name>": {"chute_id": "<chute UUID>",
--                        "image_digests": ["sha256:<64 hex>", ...]},   (optional)
--       ...}}
--
--   - only the models in the file are served; a model name resolves to its
--     pinned chute without asking the API, and a chute UUID given as the model
--     must be one of the pinned chutes;
--   - with image_digests, an instance is used only when the verifier reports
--     that its quote binds one of those images (a bound quote, VM image 1.6.0 or
--     later, and a verifier that reports the attested image).
--
-- A chute pinned by several models must have the same image_digests in each.
-- The file is read once, at start (init_by_lua); a bad file stops the start.
--

local cjson = require("cjson.safe")

local _M = {}

local MAX_FILE_BYTES = 1024 * 1024

local state = nil  -- nil: no pin file

local function is_uuid(s)
    return type(s) == "string" and #s == 36
        and s:match("^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$") ~= nil
end

local function hex(bytes)
    return (bytes:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end

--- Read E2EE_PINS (or the path given); raises with a message on a bad file.
function _M.load(path)
    path = path or os.getenv("E2EE_PINS")
    if path == nil or path == "" then
        state = nil
        return nil
    end
    local f, err = io.open(path, "rb")
    if not f then
        error("E2EE_PINS: cannot read " .. path .. ": " .. tostring(err), 0)
    end
    local text = f:read(MAX_FILE_BYTES + 1)
    f:close()
    if not text or #text > MAX_FILE_BYTES then
        error("E2EE_PINS: " .. path .. " is empty or larger than " .. MAX_FILE_BYTES .. " bytes", 0)
    end
    local doc = cjson.decode(text)
    if type(doc) ~= "table" or type(doc.models) ~= "table" then
        error("E2EE_PINS: " .. path .. " must be a JSON object with a \"models\" object", 0)
    end

    local models, chutes, count, with_digests = {}, {}, 0, false
    for name, entry in pairs(doc.models) do
        if type(name) ~= "string" or name == "" then
            error("E2EE_PINS: a model name must be a non-empty string", 0)
        end
        if type(entry) ~= "table" or not is_uuid(entry.chute_id) then
            error("E2EE_PINS: model '" .. name .. "' needs a chute_id that is a UUID", 0)
        end
        local chute_id = entry.chute_id:lower()
        local digests, listed = nil, {}
        if entry.image_digests ~= nil then
            if type(entry.image_digests) ~= "table" or #entry.image_digests == 0 then
                error("E2EE_PINS: model '" .. name .. "': image_digests must be a non-empty list", 0)
            end
            digests = {}
            for _, digest in ipairs(entry.image_digests) do
                if type(digest) ~= "string" or not digest:match("^sha256:" .. ("%x"):rep(64) .. "$")
                        or digest:find("[A-F]") then
                    error("E2EE_PINS: model '" .. name .. "': an image digest must be "
                          .. "sha256:<64 lowercase hex>", 0)
                end
                digests[digest] = true
                listed[#listed + 1] = digest
            end
            with_digests = true
        end
        for key in pairs(entry) do
            if key ~= "chute_id" and key ~= "image_digests" then
                error("E2EE_PINS: model '" .. name .. "': unknown field '" .. tostring(key) .. "'", 0)
            end
        end
        table.sort(listed)
        local signature = table.concat(listed, ",")
        local seen = chutes[chute_id]
        if seen and seen.signature ~= signature then
            error("E2EE_PINS: chute " .. chute_id .. " is pinned with different image_digests", 0)
        end
        chutes[chute_id] = seen or { chute_id = chute_id, image_digests = digests,
                                     signature = signature }
        models[name] = chutes[chute_id]
        count = count + 1
    end
    for key in pairs(doc) do
        if key ~= "models" then
            error("E2EE_PINS: unknown top-level field '" .. tostring(key) .. "'", 0)
        end
    end

    if with_digests and os.getenv("E2EE_ALLOW_UNVERIFIED_KEYS") == "true" then
        error("E2EE_PINS pins image digests, which only the attestation verifier can check; "
              .. "E2EE_ALLOW_UNVERIFIED_KEYS=true turns it off", 0)
    end
    if with_digests then
        ngx.log(ngx.WARN, "E2EE_PINS pins image digests: an instance is used only when the ",
                "verifier reports its quote's bound image (workload.image_digest)")
    end

    local sha256 = require("resty.sha256"):new()
    sha256:update(text)
    state = {
        models = models,
        chutes = chutes,
        summary = {
            file = path:match("[^/]+$"),
            sha256 = hex(sha256:final()),
            models = count,
            image_digests = with_digests,
        },
    }
    return state.summary
end

function _M.enabled()
    return state ~= nil
end

--- The pin for a model name, or for a chute UUID given as the model.
-- @return {chute_id, image_digests (set or nil)}, or nil
function _M.lookup(model)
    if not state then
        return nil
    end
    local entry = state.models[model]
    if entry then
        return entry
    end
    if is_uuid(model) then
        return state.chutes[model:lower()]
    end
    return nil
end

--- The pinned image digests of a chute (a set), or nil when none are pinned.
function _M.image_digests(chute_id)
    local entry = state and state.chutes[chute_id]
    return entry and entry.image_digests
end

--- For /health: the file's name and sha256, the number of models, whether
-- image digests are pinned; nil without a pin file.
function _M.summary()
    return state and state.summary
end

return _M
