--
-- responses_handler.lua - Handler for OpenAI Responses API (/v1/responses)
--
-- Translates Responses API requests to OpenAI chat completions,
-- sends through the E2EE pipeline, and translates responses back.
--

local cjson = require("cjson.safe").new()
cjson.decode_array_with_array_mt(true)
cjson.encode_number_precision(16)
local e2ee = require("e2ee_handler")
local text = require("e2ee_text")
local resp_fmt = require("responses_format")

local _M = {}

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
        return e2ee.send_error(400, "missing request body")
    end

    local resp_body, err = cjson.decode(body)
    if resp_body == nil then
        return e2ee.send_error(400, "invalid JSON body")
    end
    resp_body, err = e2ee.check_payload(resp_body)
    if not resp_body then
        return e2ee.send_error(400, err)
    end
    local model = resp_body.model

    local api_key
    api_key, err = e2ee.get_api_key()
    if not api_key then
        return e2ee.send_error(401, err)
    end

    local is_streaming = (resp_body.stream == true)

    -- Translate Responses request to OpenAI format (an item or field that cannot be
    -- mapped is a 400)
    local translated, oai_request, translate_err = pcall(resp_fmt.request_to_openai, resp_body)
    if not translated then
        ngx.log(ngx.NOTICE, "request translation failed: ", text.log(oai_request, 300))
        return e2ee.send_error(400, "the request has a field of an unexpected type")
    end
    if not oai_request then
        return e2ee.send_error(400, translate_err)
    end
    local oai_body = cjson.encode(oai_request)
    if not oai_body then
        return e2ee.send_error(400, "the request could not be encoded (a value that is not valid JSON)")
    end

    if not is_streaming then
        -- Non-streaming
        local decrypted, round_err = e2ee.e2ee_round_trip(
            api_key, model, oai_body, false, "/v1/chat/completions"
        )

        if not decrypted then
            return e2ee.send_error(round_err.status, round_err.message, round_err.type,
                            round_err.upstream_status)
        end

        -- Translate response back to Responses format
        local ok, response, answer_err = pcall(resp_fmt.response_from_openai, decrypted, model)
        if not ok then
            ngx.log(ngx.NOTICE, "answer translation failed: ", text.log(response, 300))
            return e2ee.send_error(502, "the instance's answer could not be translated")
        end
        if not response then
            return e2ee.send_error(502, answer_err)
        end

        ngx.header.content_type = "application/json"
        ngx.print(resp_fmt.encode(response))
    else
        -- Streaming
        ngx.header.content_type = "text/event-stream"
        ngx.header.cache_control = "no-cache"
        ngx.header["X-Accel-Buffering"] = "no"

        local stream_state = resp_fmt.new_stream_state(model)

        -- The Responses API reports usage in response.completed, so the
        -- translator receives it from every event.
        local _, round_err = e2ee.e2ee_round_trip(
            api_key, model, oai_body, true, "/v1/chat/completions", {
                include_usage = true,
                continuous_usage = true,
                on_event = function(data)
                    local ok, events = pcall(resp_fmt.stream_chunk_from_openai, stream_state,
                                             "data: " .. data)
                    if not ok then
                        ngx.log(ngx.NOTICE, "stream translation failed: ", text.log(events, 300))
                        stream_state.error = stream_state.error or {
                            code = "api_error", message = "the instance's answer could not be translated" }
                        events = {}
                    end
                    for _, evt in ipairs(events) do
                        if not ngx.print(evt) then
                            return false  -- the client has gone away
                        end
                    end
                    if stream_state.error then
                        -- The response cannot be completed: end it now and stop reading.
                        ngx.print(resp_fmt.stream_error(stream_state, stream_state.error.code,
                                                        stream_state.error.message))
                        ngx.flush(true)
                        return false
                    end
                    return ngx.flush(true) ~= nil
                end,
                on_end = function(problem)
                    if problem then
                        -- An error event, and no response.completed: the response is
                        -- not complete. An error the instance reported says more.
                        local reported = stream_state.error
                        ngx.print(resp_fmt.stream_error(stream_state,
                                                        reported and reported.code or problem.type,
                                                        reported and reported.message or problem.message))
                        ngx.flush(true)
                        return
                    end
                    local ok, events = pcall(resp_fmt.stream_end, stream_state)
                    if not ok then
                        ngx.log(ngx.NOTICE, "stream translation failed: ", text.log(events, 300))
                        events = { resp_fmt.stream_error(stream_state, "api_error",
                                                         "the instance's answer could not be translated") }
                    end
                    for _, evt in ipairs(events) do
                        ngx.print(evt)
                    end
                    ngx.flush(true)
                end,
            })

        if round_err then
            e2ee.send_error(round_err.status, round_err.message, round_err.type,
                     round_err.upstream_status)
        end
    end
end

return _M
