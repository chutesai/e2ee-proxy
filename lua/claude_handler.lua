--
-- claude_handler.lua - Handler for Claude Messages API (/v1/messages)
--
-- Translates Claude Messages API requests to OpenAI chat completions,
-- sends through the E2EE pipeline, and translates responses back.
--

local cjson = require("cjson.safe").new()
cjson.decode_array_with_array_mt(true)
local e2ee = require("e2ee_handler")
local claude_fmt = require("claude_format")

local _M = {}

-- Errors in the Messages API's shape: {"type":"error","error":{"type":...,"message":...}}
local ERROR_TYPES = {
    [400] = "invalid_request_error", [401] = "authentication_error",
    [403] = "permission_error", [404] = "not_found_error", [429] = "rate_limit_error",
    [503] = "overloaded_error",
}

local function send_error(status, message, error_type)
    ngx.status = status
    ngx.header.content_type = "application/json"
    ngx.say(cjson.encode({
        type = "error",
        error = {
            type = error_type or ERROR_TYPES[status] or "api_error",
            message = message,
        },
    }))
    return ngx.exit(status)
end

function _M.handle()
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
        return send_error(400, "missing request body")
    end

    local claude_body = cjson.decode(body)
    if not claude_body then
        return send_error(400, "invalid JSON body")
    end

    local model = claude_body.model
    if not model then
        return send_error(400, "missing 'model' field")
    end

    local api_key, err = e2ee.get_api_key()
    if not api_key then
        return send_error(401, err)
    end

    local is_streaming = (claude_body.stream == true)

    -- Translate Claude request to OpenAI format
    local oai_request = claude_fmt.request_to_openai(claude_body)
    local oai_body = cjson.encode(oai_request)

    if not is_streaming then
        -- Non-streaming
        local decrypted, round_err = e2ee.e2ee_round_trip(
            api_key, model, oai_body, false, "/v1/chat/completions"
        )

        if not decrypted then
            if round_err.raw then
                ngx.status = round_err.status
                ngx.header.content_type = round_err.content_type or "application/json"
                ngx.print(round_err.message)
                return
            end
            return send_error(round_err.status, round_err.message, round_err.type)
        end

        -- Translate response back to Claude format
        local claude_resp = claude_fmt.response_from_openai(decrypted, model)
        if not claude_resp then
            return send_error(502, "failed to translate response")
        end

        ngx.header.content_type = "application/json"
        ngx.print(claude_fmt.encode(claude_resp))
    else
        -- Streaming
        ngx.header.content_type = "text/event-stream"
        ngx.header.cache_control = "no-cache"
        ngx.header["X-Accel-Buffering"] = "no"

        local stream_state = claude_fmt.new_stream_state(model)

        -- The Messages API always reports usage (message_start, message_delta), so
        -- the translator receives it from every event.
        local _, round_err = e2ee.e2ee_round_trip(
            api_key, model, oai_body, true, "/v1/chat/completions", {
                include_usage = true,
                continuous_usage = true,
                on_event = function(data)
                    local events = claude_fmt.stream_chunk_from_openai(stream_state,
                                                                       "data: " .. data)
                    for _, evt in ipairs(events) do
                        if not ngx.print(evt) then
                            return false  -- the client has gone away
                        end
                    end
                    return ngx.flush(true) ~= nil
                end,
                on_end = function(problem)
                    if problem then
                        -- An error event, and no closing events: the message is not complete.
                        ngx.print("event: error\ndata: ", cjson.encode({
                            type = "error",
                            error = { type = problem.type, message = problem.message },
                        }), "\n\n")
                        ngx.flush(true)
                        return
                    end
                    for _, evt in ipairs(claude_fmt.stream_end(stream_state)) do
                        ngx.print(evt)
                        ngx.flush(true)
                    end
                end,
            })

        if round_err then
            if round_err.raw then
                ngx.status = round_err.status
                ngx.header.content_type = round_err.content_type or "application/json"
                ngx.print(round_err.message)
            else
                send_error(round_err.status, round_err.message, round_err.type)
            end
        end
    end
end

return _M
