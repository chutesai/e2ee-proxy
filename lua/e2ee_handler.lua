--
-- e2ee_handler.lua - Main nginx request handler
--
-- Transparently intercepts OpenAI-compatible requests, encrypts them
-- using the E2EE protocol, sends to api.chutes.ai, and decrypts responses.
--
-- Handles both streaming (SSE) and non-streaming responses.
-- Exposes reusable core functions for other format handlers.
--

local crypto = require("e2ee_crypto")
local discovery = require("e2ee_discovery")
local config = require("e2ee_config")
local verifier = require("e2ee_verifier")
local stream = require("e2ee_stream")
local json = require("e2ee_json")
local text = require("e2ee_text")
local upstream = require("e2ee_http")
local cjson = require("cjson.safe")
local http = require("resty.http")

local _M = {}

-- "stream" (default): streams are relayed as they come, with the v1 checks in
-- lua/e2ee_stream.lua. "buffered": the instance is asked for a complete answer
-- (one sealed blob) and the stream is made from it here.
local STREAM_MODE = os.getenv("E2EE_STREAM_MODE") or "stream"
if STREAM_MODE ~= "stream" and STREAM_MODE ~= "buffered" then
    error("E2EE_STREAM_MODE must be stream or buffered", 0)
end

--- Extract API key from Authorization header or x-api-key
function _M.get_api_key()
    local headers = ngx.req.get_headers()

    -- Check x-api-key first (Anthropic SDK uses this)
    local key = headers["x-api-key"]
    if type(key) == "table" then
        return nil, "repeated x-api-key header"
    end
    if key then
        return key
    end

    -- Fall back to Authorization header (OpenAI SDK)
    local auth = headers["Authorization"]
    if type(auth) == "table" then
        return nil, "repeated Authorization header"
    end
    if not auth then
        return nil, "missing Authorization header"
    end
    -- Support both "Bearer <key>" and raw "<key>" formats
    key = auth:match("^Bearer%s+(.+)$")
    if not key then
        key = auth
    end
    return key
end

--- Send error response (OpenAI shape). upstream_status: the relay's status, for
-- an upstream_error.
function _M.send_error(status, message, error_type, upstream_status)
    ngx.status = status
    ngx.header.content_type = "application/json"
    ngx.say(cjson.encode({
        error = {
            message = message,
            type = error_type or "proxy_error",
            status = upstream_status,
        }
    }))
    return ngx.exit(status)
end

local MAX_ERROR_MESSAGE = 4096
-- The most read of the relay's error answers, of a non-streaming answer, and of
-- the model list.
local MAX_ERROR_BODY = 65536
local MAX_ANSWER_BYTES = 64 * 1024 * 1024
local MAX_MODEL_LIST_BYTES = 16 * 1024 * 1024

-- The paths the proxy forwards in X-E2E-Path: letters, digits and / _ . - only.
local MAX_PATH = 256

--- A non-200 answer from the relay, as the proxy's own JSON error: the relay's
-- bytes are never passed on as they are. An error status (4xx, 5xx) is kept;
-- any other status is a 502, so the relay's text never reaches the client as a
-- success. An instance's error detail may be sealed to the request's response
-- key (base64 in {"detail": ...}): it is opened when it authenticates under that
-- key and is an error document; otherwise the message is the relay's text
-- (valid UTF-8, at most MAX_ERROR_MESSAGE bytes).
local function upstream_error(status, body, response_sk)
    if status < 400 then
        return {status = 502, type = "upstream_error", upstream_status = status,
                message = "unexpected upstream status " .. status}
    end
    local doc = cjson.decode(body or "")
    local detail = type(doc) == "table" and doc.detail
    if type(detail) == "string" and response_sk then
        local inner = cjson.decode(detail)
        if type(inner) == "table" and type(inner.detail) == "string" then
            detail = inner.detail
        end
        local blob = ngx.decode_base64(detail)
        if blob and #blob >= crypto.MLKEM_CT_SIZE + 28 then
            local opened = crypto.decrypt_response(blob, response_sk)
            local sealed = opened and cjson.decode(opened)
            local message = type(sealed) == "table"
                and (sealed.detail or (type(sealed.error) == "table" and sealed.error.message))
            if message then
                if type(message) ~= "string" then
                    message = cjson.encode(message) or "?"
                end
                return {status = status, type = "upstream_error", upstream_status = status,
                        message = text.utf8("upstream status " .. status .. "; sealed detail: "
                                            .. message, MAX_ERROR_MESSAGE)}
            end
        end
    end
    local message = text.utf8(body or "", MAX_ERROR_MESSAGE)
    if message == "" then
        message = "upstream status " .. status
    end
    return {status = status, type = "upstream_error", upstream_status = status, message = message}
end

--- The start of a relay's error answer (at most MAX_ERROR_BODY bytes).
-- @return the text, and whether the connection may be reused
local function read_error_body(res)
    local body, complete = upstream.read_body(res, MAX_ERROR_BODY, true)
    return body or "", body ~= nil and complete
end

--- E2EE round-trip: encrypt request, send, decrypt response
-- For non-streaming: returns (decrypted_json_string, nil) or (nil, {status=N, message=S})
-- For streaming, stream_opts = {include_usage, continuous_usage, on_event(data),
-- on_end(err)}: on_event gets each event's data text, on_end(nil) a complete
-- stream or on_end({type, message}) a failed one (lua/e2ee_stream.lua). Errors
-- before the stream starts are returned as for non-streaming.
function _M.e2ee_round_trip(api_key, model, body_json, is_streaming, e2e_path, stream_opts)
    local err

    if is_streaming and STREAM_MODE == "buffered" then
        -- Ask for the complete answer and make the stream from it. Only the
        -- "stream" and "stream_options" members change; the rest of the body
        -- keeps its bytes.
        local request = json.rewrite(body_json, {stream = "false", stream_options = false})
        if not request then
            return nil, {status = 400, message = "invalid JSON body"}
        end
        local answer, round_err = _M.e2ee_round_trip(api_key, model, request, false, e2e_path)
        if not answer then
            return nil, round_err
        end
        local events
        events, err = stream.synthesize(answer)
        if not events then
            return nil, {status = 502, type = "upstream_error",
                         message = "the instance's answer is not a completion"}
        end
        local reader = stream.new(nil, stream_opts)
        for _, data in ipairs(events) do
            reader:event_line("data: " .. data)
        end
        reader:event_line("data: [DONE]")
        return true, nil
    end

    if verifier.refuses_everything() then
        -- Nothing could be verified: refuse before any API call.
        return nil, {status = 503, type = "model_attestation_unavailable",
                     message = "no attestation verifier is configured (E2EE_VERIFIER_SOCKET)"}
    end

    -- Resolve model -> chute_id
    local chute_id, status, confidential
    chute_id, err, status, confidential = discovery.resolve_chute_id(model, api_key)
    if not chute_id then
        return nil, {status = status or 404, message = err}
    end

    -- Only keys the attestation verifier vouches for are used, unless an escape is set.
    local mode = verifier.mode(confidential)
    if mode == "unverified" then
        ngx.log(ngx.WARN, "encrypting to an UNVERIFIED E2E key for chute ", chute_id,
                " (E2EE_ALLOW_UNVERIFIED_KEYS or ALLOW_NON_CONFIDENTIAL is set)")
    end

    -- Up to three attempts: a rejected nonce lists the chute again, and an
    -- instance whose listed key does not work is left for another one.
    local MAX_ATTEMPTS = 3
    local res, httpc, response_sk, instance
    local relist = false
    for attempt = 1, MAX_ATTEMPTS do
        if relist then
            discovery.invalidate_nonces(chute_id, api_key)
            relist = false
        end
        local nonce, err_type
        instance, nonce, err, err_type = discovery.get_nonce(chute_id, api_key, mode)
        if not instance then
            return nil, {status = 503, message = err, type = err_type}
        end

        ngx.log(ngx.INFO, "attempt ", attempt, ": instance=", instance.instance_id,
                " chute=", chute_id)

        -- Re-check immediately before encrypting: the verdict is still a pass for
        -- exactly this key (cache only, no I/O).
        if mode == "verify" and not verifier.recheck(chute_id, instance) then
            ngx.log(ngx.WARN, "instance ", instance.instance_id, " is no longer verified")
            discovery.release_instance(chute_id, instance.instance_id)
            if attempt == MAX_ATTEMPTS then
                return nil, {status = 503, type = "model_attestation_failed",
                             message = "no listed instance of chute " .. chute_id
                                 .. " has an attested E2E key"}
            end
            goto continue
        end

        -- The answer's X-E2EE-Key header (lua/e2ee_local_access.lua).
        ngx.ctx.e2ee_key = mode == "verify" and "attested" or "unverified"

        -- Build encrypted request
        local blob, kind
        blob, response_sk, err, kind = crypto.build_e2ee_request(instance.e2e_pubkey, body_json)
        if not blob then
            if kind == "body" then
                return nil, {status = 400, message = err}
            end
            if kind ~= "key" then
                return nil, {status = 500, message = "encryption failed: " .. (err or "unknown")}
            end
            ngx.log(ngx.WARN, "instance ", instance.instance_id, " has an unusable key: ", err)
            discovery.release_instance(chute_id, instance.instance_id)
            if attempt == MAX_ATTEMPTS then
                return nil, {status = 502, message = "no listed instance has a usable key"}
            end
            goto continue
        end

        -- Connect to upstream
        httpc = http.new()
        httpc:set_timeouts(5000, 30000, 300000)

        do
            local url_parts = httpc:parse_uri(config.api_base() .. "/e2e/invoke")
            local scheme, host, port, path = url_parts[1], url_parts[2], url_parts[3], url_parts[4]
            local default_port = (scheme == "https" and port == 443)
                or (scheme == "http" and port == 80)

            local ok
            ok, err = httpc:connect(host, port)
            if not ok then
                return nil, {status = 502, message = "upstream connect failed: " .. (err or "unknown")}
            end

            if scheme == "https" then
                local session
                session, err = httpc:ssl_handshake(nil, host, true)
                if not session then
                    httpc:close()
                    return nil, {status = 502, message = "upstream SSL failed: " .. (err or "unknown")}
                end
            end

            -- Send request
            res, err = httpc:request({
                method = "POST",
                path = path,
                body = blob,
                headers = {
                    ["Host"] = default_port and host or (host .. ":" .. port),
                    ["Authorization"] = "Bearer " .. api_key,
                    ["X-Chute-Id"] = chute_id,
                    ["X-Instance-Id"] = instance.instance_id,
                    ["X-E2E-Nonce"] = nonce,
                    ["X-E2E-Stream"] = tostring(is_streaming),
                    ["X-E2E-Path"] = e2e_path,
                    ["Content-Type"] = "application/octet-stream",
                },
            })
        end

        if not res then
            httpc:close()
            return nil, {status = 502, message = "upstream request failed: " .. (err or "unknown")}
        end

        -- Retry on 403 nonce errors (the same instance, listed again)
        if res.status == 403 and attempt < MAX_ATTEMPTS then
            local err_body, reusable = read_error_body(res)
            ngx.log(ngx.WARN, "403 on attempt ", attempt,
                    ": instance=", instance.instance_id,
                    " chute=", chute_id)
            if err_body:find("nonce", 1, true) then
                ngx.log(ngx.WARN, "nonce rejected, retrying with fresh nonce")
                httpc:close()
                relist = true
            else
                if reusable then httpc:set_keepalive() else httpc:close() end
                return nil, upstream_error(403, err_body, response_sk)
            end
        else
            break
        end
        ::continue::
    end

    -- Non-200: the proxy's own error. An instance that is at capacity, gone or
    -- failing is left: the next request moves to another one. (A 429 for the
    -- account's own limits keeps the instance.)
    if res.status ~= 200 then
        local err_body, reusable = read_error_body(res)
        local status = res.status
        if status == 404 or status == 410 or status >= 500
                or (status == 429 and err_body:find("capacity", 1, true)) then
            discovery.release_instance(chute_id, instance.instance_id)
        end
        if reusable then httpc:set_keepalive() else httpc:close() end
        return nil, upstream_error(status, err_body, response_sk)
    end

    if not is_streaming then
        -- Non-streaming: read full body, decrypt, return
        local response_blob, read_err, too_large = upstream.read_body(res, MAX_ANSWER_BYTES)
        if not response_blob then
            httpc:close()
            if too_large then
                discovery.release_instance(chute_id, instance.instance_id)
                return nil, {status = 502, type = "upstream_error",
                             message = "the answer is larger than " .. MAX_ANSWER_BYTES .. " bytes"}
            end
            return nil, {status = 502, type = "upstream_error",
                         message = "reading the answer failed: " .. (read_err or "unknown")}
        end
        if #response_blob == 0 then
            httpc:set_keepalive()
            return nil, {status = 502, message = "empty response from upstream"}
        end

        local decrypted
        decrypted, err = crypto.decrypt_response(response_blob, response_sk)
        if not decrypted then
            httpc:set_keepalive()
            discovery.release_instance(chute_id, instance.instance_id)
            return nil, {status = 502, type = "e2e_decrypt_failed",
                         message = "failed to decrypt response: " .. (err or "unknown")}
        end

        httpc:set_keepalive()
        return decrypted, nil
    else
        -- Streaming: read the relay's SSE lines (lua/e2ee_stream.lua).
        local body_reader = res.body_reader
        if not body_reader then
            httpc:close()
            return nil, {status = 502, message = "no body reader"}
        end

        local on_end = stream_opts.on_end
        local failed = false
        local reader = stream.new(response_sk, {
            include_usage = stream_opts.include_usage,
            continuous_usage = stream_opts.continuous_usage,
            choices = stream_opts.choices,
            on_event = stream_opts.on_event,
            on_end = function(problem)
                failed = problem ~= nil
                on_end(problem)
            end,
        })
        -- The pending (incomplete) line is kept in pieces and joined once its
        -- end arrives, so a long line costs linear time.
        local pending, pending_size = {}, 0
        local read_error
        while not reader.ended do
            local chunk
            chunk, read_error = body_reader(65536)
            if read_error then
                ngx.log(ngx.WARN, "stream read error: ", read_error)
                break
            end
            if not chunk then break end
            local start_at = 1
            while not reader.ended do
                local pos = chunk:find("\n", start_at, true)
                if not pos then break end
                pending[#pending + 1] = chunk:sub(start_at, pos - 1)
                reader:relay_line(table.concat(pending))
                pending, pending_size = {}, 0
                start_at = pos + 1
            end
            if start_at <= #chunk then
                pending[#pending + 1] = chunk:sub(start_at)
                pending_size = pending_size + #chunk - start_at + 1
                if pending_size > stream.MAX_LINE then
                    reader:fail("e2e_stream_error", "a relay line is too long")
                end
            end
        end
        if not reader.ended and pending_size > 0 then
            reader:relay_line(table.concat(pending))
        end
        reader:close(read_error)

        if reader.ignored > 0 then
            ngx.log(ngx.NOTICE, "ignored ", reader.ignored, " plaintext relay lines in the ",
                    "stream from instance ", instance.instance_id)
        end
        if reader.dropped > 0 then
            ngx.log(ngx.NOTICE, "dropped ", reader.dropped, " decrypted lines that are not ",
                    "events, from instance ", instance.instance_id)
        end
        if reader.aborted then
            ngx.log(ngx.INFO, "the stream from instance ", instance.instance_id,
                    " was closed early (the client went away, or the answer could not be ",
                    "translated)")
        end
        if failed and reader.failed == "e2e_stream_error" then
            discovery.release_instance(chute_id, instance.instance_id)
        end
        -- The rest of the relay's answer is not read: the connection is not reused.
        httpc:close()
        return true, nil
    end
end

--- GET /v1/models: the model list from CHUTES_MODELS_BASE (no E2EE). A 200
-- answer is passed on as JSON; any other is the proxy's own error.
function _M.handle_models()
    local headers = ngx.req.get_headers()
    local auth = headers["Authorization"]
    if type(auth) ~= "string" and type(headers["x-api-key"]) == "string" then
        auth = "Bearer " .. headers["x-api-key"]
    end
    local args = ngx.var.args
    local res, err = upstream.get(config.models_base() .. "/v1/models"
                                  .. (args and ("?" .. args) or ""),
                                  { ["Authorization"] = type(auth) == "string" and auth or nil },
                                  15000, MAX_MODEL_LIST_BYTES)
    if not res then
        return _M.send_error(502, "model list request failed: " .. (err or "unknown"))
    end
    if res.status ~= 200 then
        local failed = upstream_error(res.status, res.body)
        return _M.send_error(failed.status, failed.message, failed.type, failed.upstream_status)
    end
    ngx.header.content_type = "application/json"
    ngx.print(res.body)
end

--- The client's request: a JSON object with a string model.
-- @return the decoded body; or nil and the error message
function _M.check_payload(payload)
    if type(payload) ~= "table" then
        return nil, "the request body must be a JSON object"
    end
    if payload.model == nil then
        return nil, "missing 'model' field"
    end
    if type(payload.model) ~= "string" or payload.model == "" then
        return nil, "'model' must be a non-empty string"
    end
    return payload
end

--- Main handler for /v1/chat/completions (and other /v1/* paths)
function _M.handle()
    -- The path goes to the relay in a header: only the characters API paths use.
    local original_path = ngx.var.uri
    if #original_path > MAX_PATH or original_path:find("[^A-Za-z0-9/_%.%-]") then
        return _M.send_error(400, "unsupported characters in the request path")
    end

    -- Read request body
    ngx.req.read_body()
    local body = ngx.req.get_body_data()
    if not body then
        local file = ngx.req.get_body_file()
        if file then
            local f = io.open(file, "rb")
            if f then
                body = f:read("*a")
                f:close()
            end
        end
    end

    if not body then
        return _M.send_error(400, "missing request body")
    end

    local payload, err = cjson.decode(body)
    if payload == nil then
        return _M.send_error(400, "invalid JSON body")
    end
    payload, err = _M.check_payload(payload)
    if not payload then
        return _M.send_error(400, err)
    end
    local model = payload.model

    local is_streaming = (payload.stream == true)

    local api_key
    api_key, err = _M.get_api_key()
    if not api_key then
        return _M.send_error(401, err)
    end

    if not is_streaming then
        local decrypted, round_err = _M.e2ee_round_trip(api_key, model, body, false, original_path)
        if not decrypted then
            return _M.send_error(round_err.status, round_err.message, round_err.type,
                                 round_err.upstream_status)
        end
        ngx.header.content_type = "application/json"
        ngx.print(decrypted)
    else
        -- Set up streaming headers
        ngx.header.content_type = "text/event-stream"
        ngx.header.cache_control = "no-cache"
        ngx.header["X-Accel-Buffering"] = "no"

        local include_usage, continuous_usage, choices = stream.usage_options(payload)
        local _, round_err = _M.e2ee_round_trip(api_key, model, body, true, original_path, {
            include_usage = include_usage,
            continuous_usage = continuous_usage,
            choices = choices,
            on_event = function(data)
                -- false when the client has gone away: the stream is then closed.
                return ngx.print("data: ", data, "\n\n") ~= nil and ngx.flush(true) ~= nil
            end,
            on_end = function(problem)
                if problem then
                    -- No [DONE]: the client must not take a cut stream as complete.
                    ngx.print("data: ", cjson.encode({error = problem}), "\n\n")
                else
                    ngx.print("data: [DONE]\n\n")
                end
                ngx.flush(true)
            end,
        })

        if round_err then
            _M.send_error(round_err.status, round_err.message, round_err.type,
                          round_err.upstream_status)
        end
    end
end

return _M
