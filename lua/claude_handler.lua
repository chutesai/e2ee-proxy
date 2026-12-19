--
-- claude_handler.lua - Handler for Claude Messages API (/v1/messages)
--
-- Translates Claude Messages API requests to OpenAI chat completions,
-- sends through the E2EE pipeline, and translates responses back.
--

local cjson = require("cjson.safe").new()
cjson.decode_array_with_array_mt(true)
cjson.encode_number_precision(16)
local e2ee = require("e2ee_handler")
local text = require("e2ee_text")
local claude_fmt = require("claude_format")

local _M = {}

-- Errors in the Messages API's shape: {"type":"error","error":{"type":...,"message":...}}
local ERROR_TYPES = {
    [400] = "invalid_request_error", [401] = "authentication_error",
    [403] = "permission_error", [404] = "not_found_error", [429] = "rate_limit_error",
    [503] = "overloaded_error",
}

local function send_error(status, message, error_type, upstream_status)
    ngx.status = status
    ngx.header.content_type = "application/json"
    ngx.say(cjson.encode({
        type = "error",
        error = {
            type = error_type or ERROR_TYPES[status] or "api_error",
            message = message,
            status = upstream_status,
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

    local claude_body, err = cjson.decode(body)
    if claude_body == nil then
        return send_error(400, "invalid JSON body")
    end
    claude_body, err = e2ee.check_payload(claude_body)
    if not claude_body then
        return send_error(400, err)
    end
    local model = claude_body.model

    local api_key
    api_key, err = e2ee.get_api_key()
    if not api_key then
        return send_error(401, err)
    end

    local is_streaming = (claude_body.stream == true)

    -- Translate Claude request to OpenAI format (a field that cannot be mapped is a 400)
    local translated, oai_request, translate_err = pcall(claude_fmt.request_to_openai, claude_body)
    if not translated then
        ngx.log(ngx.NOTICE, "request translation failed: ", text.log(oai_request, 300))
        return send_error(400, "the request has a field of an unexpected type")
    end
    if not oai_request then
        return send_error(400, translate_err)
    end
    local oai_body = cjson.encode(oai_request)
    if not oai_body then
        return send_error(400, "the request could not be encoded (a value that is not valid JSON)")
    end

    if not is_streaming then
        -- Non-streaming
        local decrypted, round_err = e2ee.e2ee_round_trip(
            api_key, model, oai_body, false, "/v1/chat/completions"
        )

        if not decrypted then
            return send_error(round_err.status, round_err.message, round_err.type,
                            round_err.upstream_status)
        end

        -- Translate response back to Claude format
        local ok, answer, answer_err = pcall(claude_fmt.response_from_openai, decrypted, model)
        if not ok then
            ngx.log(ngx.NOTICE, "answer translation failed: ", text.log(answer, 300))
            return send_error(502, "the instance's answer could not be translated")
        end
        if not answer then
            return send_error(502, answer_err)
        end

        ngx.header.content_type = "application/json"
        ngx.print(answer)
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
                    local ok, events = pcall(claude_fmt.stream_chunk_from_openai, stream_state,
                                             "data: " .. data)
                    if not ok then
                        ngx.log(ngx.NOTICE, "stream translation failed: ", text.log(events, 300))
                        stream_state.error = stream_state.error or {
                            type = "api_error", message = "the instance's answer could not be translated" }
                        events = {}
                    end
                    for _, evt in ipairs(events) do
                        if not ngx.print(evt) then
                            return false  -- the client has gone away
                        end
                    end
                    if stream_state.error then
                        -- The message cannot be completed: end it now and stop reading.
                        ngx.print(claude_fmt.stream_error(stream_state.error.type,
                                                          stream_state.error.message))
                        ngx.flush(true)
                        return false
                    end
                    return ngx.flush(true) ~= nil
                end,
                on_end = function(problem)
                    if problem then
                        -- An error event, and no closing events: the message is not
                        -- complete. An error the instance reported says more.
                        local reported = stream_state.error or problem
                        ngx.print(claude_fmt.stream_error(reported.type, reported.message))
                        ngx.flush(true)
                        return
                    end
                    local ok, events = pcall(claude_fmt.stream_end, stream_state)
                    if not ok then
                        ngx.log(ngx.NOTICE, "stream translation failed: ", text.log(events, 300))
                        events = { claude_fmt.stream_error("api_error",
                                                           "the instance's answer could not be translated") }
                    end
                    for _, evt in ipairs(events) do
                        ngx.print(evt)
                    end
                    ngx.flush(true)
                end,
            })

        if round_err then
            send_error(round_err.status, round_err.message, round_err.type,
                     round_err.upstream_status)
        end
    end
end

return _M
