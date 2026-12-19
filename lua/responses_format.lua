--
-- responses_format.lua - OpenAI Responses API <-> Chat Completions translation
--
-- Requests: input items of type message (or the short form {"role", "content"}
-- without a type), function_call, function_call_output and reasoning are
-- mapped; any other item, and a tool_choice that cannot be mapped, is refused
-- (nil and a message: the handler answers 400).
--
-- Answers: the instance's chat completion becomes a response.
--   - status: "length" is incomplete (max_output_tokens), "content_filter"
--     incomplete (content_filter), otherwise completed.
--   - A function call's arguments are the instance's text, unchanged ("{}"
--     when empty); a call without an id or name, or with arguments that are
--     not a JSON object, is an error (502 for a complete answer; an error event
--     in a stream).
--
-- Streams: each output item (reasoning, message, each function call) gets its
-- own output_index, and the open item is finished before the next is added.
-- A stream ends with response.completed (or response.incomplete) only when the
-- instance sent a finish_reason, every call is complete and no error came;
-- otherwise it ends with an error event. An error object from the instance
-- ({"error": ...}) ends the stream with an error event.
--
-- Values that are JSON null (or of an unexpected type) are treated as absent.
--

local cjson = require("cjson.safe").new()
cjson.decode_array_with_array_mt(true)
cjson.encode_number_precision(16)
cjson.encode_escape_forward_slash(false)
local think = require("e2ee_think")
local claude_format = require("claude_format")
local text_safe = require("e2ee_text")

local _M = {}

local MAX_STREAM_STATE = 16 * 1024 * 1024
local MAX_ERROR_MESSAGE = 4096

local object_text = claude_format._object_text

local function str(value)
    return type(value) == "string" and value or nil
end

local function tbl(value)
    return type(value) == "table" and value or nil
end

-- A finite number (NaN and infinities cannot be encoded as JSON).
local function num(value)
    if type(value) == "number" and value == value and value > -math.huge
            and value < math.huge then
        return value
    end
    return nil
end

local function array(t)
    return setmetatable(t or {}, cjson.array_mt)
end

function _M.encode(value)
    return cjson.encode(value)
end

--- Generate a unique response ID
local function gen_response_id()
    return "resp_" .. string.format("%x", math.floor(ngx.now() * 1000)) .. string.format("%04x", math.random(0, 65535))
end

--- Generate a unique item ID
local function gen_item_id()
    return "item_" .. string.format("%x", math.floor(ngx.now() * 1000)) .. string.format("%04x", math.random(0, 65535))
end

-- ============= Requests =============

--- Convert response content (string or array of parts): text only becomes a
-- string; with images, chat-completions parts (text and image_url).
-- @return the content; or nil and an error message for a part that cannot be
--         mapped
function _M._convert_response_content(content)
    if type(content) == "string" then
        return content
    elseif type(content) == "table" then
        local texts, parts, images = {}, array(), false
        for _, part in ipairs(content) do
            local text
            if type(part) == "string" then
                text = part
            elseif type(part) ~= "table" then
                -- not a content part
            elseif part.type == "input_text" or part.type == "output_text" or part.type == "text" then
                text = str(part.text) or ""
            elseif part.type == "refusal" then
                text = str(part.refusal) or ""
            elseif part.type == "input_image" then
                local url = str(part.image_url)
                    or str(tbl(part.image_url) and part.image_url.url)
                if not url then
                    return nil, "an input_image part needs an image_url (file ids are not supported)"
                end
                images = true
                parts[#parts + 1] = {type = "image_url",
                                     image_url = {url = url, detail = str(part.detail)}}
            else
                return nil, "content parts of type '" .. tostring(part.type) .. "' are not supported"
            end
            if text then
                texts[#texts + 1] = text
                parts[#parts + 1] = {type = "text", text = text}
            end
        end
        if images then
            return parts
        end
        return table.concat(texts, "\n")
    end
    return ""
end

--- tool_choice: "none" | "auto" | "required", or {"type": "function", "name": ...}
-- (also the chat-completions form). @return the mapped value; or nil and an error
local function map_tool_choice(choice)
    if choice == nil or choice == cjson.null then
        return nil
    end
    if choice == "none" or choice == "auto" or choice == "required" then
        return choice
    end
    if type(choice) == "table" and choice.type == "function" then
        local name = str(choice.name) or str(tbl(choice["function"]) and choice["function"].name)
        if name then
            return { type = "function", ["function"] = { name = name } }
        end
        return nil, "tool_choice of type 'function' needs a name"
    end
    local kind = type(choice) == "table" and tostring(choice.type) or tostring(choice)
    return nil, "tool_choice '" .. kind .. "' is not supported"
end

--- Convert Responses API request to Chat Completions request
-- @return the request table; or nil and an error message (a 400)
function _M.request_to_openai(resp_body)
    local messages = array()

    -- Stored conversations: the proxy keeps none, so the whole conversation
    -- must be in input.
    for _, name in ipairs({ "previous_response_id", "conversation" }) do
        if resp_body[name] ~= nil and resp_body[name] ~= cjson.null then
            return nil, name .. " is not supported: send the whole conversation in input"
        end
    end

    -- Instructions -> system message
    if str(resp_body.instructions) and resp_body.instructions ~= "" then
        messages[#messages + 1] = {role = "system", content = resp_body.instructions}
    end

    -- Input conversion
    local input = resp_body.input
    if type(input) == "string" then
        messages[#messages + 1] = {role = "user", content = input}
    elseif type(input) == "table" then
        local pending_tool_calls = array()
        local pending_reasoning = ""

        for position, item in ipairs(input) do
            if type(item) ~= "table" then
                return nil, "input item " .. position .. " is not an object"
            end
            local kind = item.type
            if kind == nil and type(item.role) == "string" then
                kind = "message"  -- the short form {"role": ..., "content": ...}
            end
            if kind == "message" then
                local role = str(item.role) or "user"
                local content, content_err = _M._convert_response_content(item.content)
                if not content then
                    return nil, content_err
                end
                if role == "assistant" and type(content) == "table" then
                    return nil, "assistant messages with images are not supported"
                end

                if role == "assistant" then
                    local msg = {role = "assistant", content = content}
                    -- Attach any pending tool calls
                    if #pending_tool_calls > 0 then
                        msg.tool_calls = pending_tool_calls
                        pending_tool_calls = array()
                    end
                    -- Prepend pending reasoning as <think> tags
                    if pending_reasoning ~= "" then
                        msg.content = "<think>" .. pending_reasoning .. "</think>" .. msg.content
                        pending_reasoning = ""
                    end
                    messages[#messages + 1] = msg
                else
                    messages[#messages + 1] = {role = role, content = content}
                end

            elseif kind == "function_call" then
                pending_tool_calls[#pending_tool_calls + 1] = {
                    id = str(item.call_id) or str(item.id) or "",
                    type = "function",
                    ["function"] = {
                        name = str(item.name) or "",
                        arguments = str(item.arguments) or "{}",
                    }
                }

            elseif kind == "function_call_output" then
                -- If there are pending tool calls, flush them as an assistant message first
                if #pending_tool_calls > 0 then
                    local msg = {role = "assistant", content = ""}
                    msg.tool_calls = pending_tool_calls
                    if pending_reasoning ~= "" then
                        msg.content = "<think>" .. pending_reasoning .. "</think>"
                        pending_reasoning = ""
                    end
                    messages[#messages + 1] = msg
                    pending_tool_calls = array()
                end

                local output = item.output
                if output == nil or output == cjson.null then
                    output = ""
                end
                if type(output) == "table" and (getmetatable(output) == cjson.array_mt
                                                or output[1] ~= nil) then
                    -- Content parts: text only (a tool message carries text).
                    local texts = {}
                    for _, part in ipairs(output) do
                        local kind = type(part) == "table" and part.type
                        if kind == "input_text" or kind == "output_text" or kind == "text" then
                            texts[#texts + 1] = str(part.text) or ""
                        else
                            return nil, "function_call_output parts of type '" .. tostring(kind)
                                .. "' are not supported"
                        end
                    end
                    output = table.concat(texts, "\n")
                end
                -- If output is a JSON object with an "output" key, extract the inner string
                if type(output) == "table" and output.output ~= nil then
                    output = output.output
                end
                if type(output) == "table" then
                    output = cjson.encode(output) or ""
                end

                messages[#messages + 1] = {
                    role = "tool",
                    content = tostring(output),
                    tool_call_id = str(item.call_id) or str(item.id) or "",
                }

            elseif kind == "reasoning" then
                -- Accumulate reasoning for next assistant message
                if str(item.text) then
                    pending_reasoning = pending_reasoning .. item.text
                end
            else
                return nil, "input item type '" .. tostring(kind) .. "' is not supported"
            end
        end

        -- Flush any remaining pending tool calls
        if #pending_tool_calls > 0 then
            local msg = {role = "assistant", content = ""}
            msg.tool_calls = pending_tool_calls
            if pending_reasoning ~= "" then
                msg.content = "<think>" .. pending_reasoning .. "</think>"
            end
            messages[#messages + 1] = msg
        end
    elseif input ~= nil and input ~= cjson.null then
        return nil, "input must be a string or an array of items"
    end

    -- If messages field is provided directly (hybrid mode), use as-is
    if tbl(resp_body.messages) and (input == nil or input == cjson.null) then
        messages = resp_body.messages
    end

    -- Build OpenAI request
    local oai = {
        model = resp_body.model,
        messages = messages,
        stream = resp_body.stream,
    }

    -- Parameter mapping
    if num(resp_body.max_output_tokens) then
        oai.max_tokens = resp_body.max_output_tokens
    elseif num(resp_body.max_tokens) then
        oai.max_tokens = resp_body.max_tokens
    end
    for _, name in ipairs({ "temperature", "top_p", "frequency_penalty", "presence_penalty",
                            "seed" }) do
        if num(resp_body[name]) then oai[name] = resp_body[name] end
    end
    if resp_body.stop ~= nil and resp_body.stop ~= cjson.null then oai.stop = resp_body.stop end
    if tbl(resp_body.metadata) then oai.metadata = resp_body.metadata end
    if str(resp_body.reasoning_effort) then oai.reasoning_effort = resp_body.reasoning_effort end
    local reasoning = tbl(resp_body.reasoning)
    if reasoning and str(reasoning.effort) then oai.reasoning_effort = reasoning.effort end

    -- Structured output: text.format -> response_format
    local format = tbl(resp_body.text) and resp_body.text.format
    if format ~= nil and format ~= cjson.null then
        local kind = type(format) == "table" and format.type
        if kind == "json_schema" then
            oai.response_format = {type = "json_schema", json_schema = {
                name = format.name, schema = format.schema, strict = format.strict,
                description = format.description }}
        elseif kind == "json_object" then
            oai.response_format = {type = "json_object"}
        elseif kind ~= "text" then
            return nil, "text.format '" .. tostring(kind) .. "' is not supported"
        end
    end
    if type(resp_body.parallel_tool_calls) == "boolean" then
        oai.parallel_tool_calls = resp_body.parallel_tool_calls
    end

    -- Tool choice
    local choice, err = map_tool_choice(resp_body.tool_choice)
    if err then
        return nil, err
    end
    oai.tool_choice = choice

    -- Tools - filter to function type only
    local tools = tbl(resp_body.tools)
    if tools and #tools > 0 then
        oai.tools = array()
        for _, tool in ipairs(tools) do
            if type(tool) == "table" and tool.type == "function" then
                if tool["function"] ~= nil then
                    -- Nested format
                    oai.tools[#oai.tools + 1] = tool
                else
                    -- Flat format
                    oai.tools[#oai.tools + 1] = {
                        type = "function",
                        ["function"] = {
                            name = tool.name,
                            description = tool.description,
                            parameters = tool.parameters,
                        }
                    }
                end
            end
        end
        if #oai.tools == 0 then oai.tools = nil end
    end

    return oai
end

-- ============= Answers =============

local NORMAL_END = { stop = true, eos = true, eos_token = true, stop_sequence = true,
                     tool_calls = true, function_call = true }

--- finish_reason -> status, incomplete_details; nil for a finish_reason that
-- does not say the answer ended normally (abort, error, or one this proxy does
-- not know). A complete answer without a finish_reason (nil) is completed.
local function map_status(finish_reason)
    if finish_reason == "length" then
        return "incomplete", {reason = "max_output_tokens"}
    elseif finish_reason == "content_filter" then
        return "incomplete", {reason = "content_filter"}
    elseif finish_reason ~= nil and not NORMAL_END[finish_reason] then
        return nil
    end
    return "completed", nil
end

local function usage_of(usage)
    usage = tbl(usage) or {}
    local input = num(usage.prompt_tokens) or 0
    local output = num(usage.completion_tokens) or 0
    return {input_tokens = input, output_tokens = output, total_tokens = input + output}
end

local function reasoning_item(id, status, text)
    return {type = "reasoning", id = id, object = "realtime.item", status = status, text = text}
end

local function message_item(id, status, text)
    local content = array()
    if text then
        content[1] = {type = "output_text", text = text, annotations = array()}
    end
    return {type = "message", id = id, object = "realtime.item", status = status,
            role = "assistant", content = content}
end

local function call_item(id, status, call_id, name, arguments)
    return {type = "function_call", id = id, object = "realtime.item", status = status,
            call_id = call_id, name = name, arguments = arguments}
end

--- Convert Chat Completions response to Responses API response (non-streaming)
-- @return the response table; or nil and an error message (a 502)
function _M.response_from_openai(openai_resp, model)
    local resp = type(openai_resp) == "string" and cjson.decode(openai_resp) or openai_resp
    if type(resp) ~= "table" then
        return nil, "the instance's answer is not a JSON object"
    end

    local choice = tbl(tbl(resp.choices) and resp.choices[1])
    if not choice then
        return nil, "the instance's answer has no choices"
    end

    local message = tbl(choice.message) or {}
    local output = array()

    -- A leading <think>...</think> is the reasoning item.
    local thinking, text = think.split(str(message.content) or "")
    if thinking then
        output[#output + 1] = reasoning_item(gen_item_id(), "completed", thinking)
    end

    -- Message output item
    output[#output + 1] = message_item(gen_item_id(), "completed", text ~= "" and text or nil)

    -- Tool calls -> function_call output items (the arguments text as it came)
    for position, tc in ipairs(tbl(message.tool_calls) or {}) do
        local fn = tbl(type(tc) == "table" and tc["function"])
        local id, name = str(type(tc) == "table" and tc.id), fn and str(fn.name)
        if not id or not name then
            return nil, "tool call " .. position .. " of the instance's answer has no id or name"
        end
        local arguments = object_text(fn.arguments)
        if not arguments then
            return nil, "the arguments of tool call " .. position .. " ('" .. name
                .. "') are not a JSON object"
                .. (choice.finish_reason == "length" and " (the answer was cut off at max_output_tokens)"
                    or "")
        end
        output[#output + 1] = call_item(gen_item_id(), "completed", id, name, arguments)
    end

    local finish_reason = str(choice.finish_reason)
    local status, details = map_status(finish_reason)
    if not status then
        return nil, "the instance's answer ended with finish_reason '" .. finish_reason .. "'"
    end
    return {
        id = gen_response_id(),
        object = "response",
        status = status,
        incomplete_details = details,
        model = model or str(resp.model) or "unknown",
        output = output,
        usage = usage_of(resp.usage),
        created_at = math.floor(ngx.now()),
    }
end

-- ============= Streaming =============

--- Create new streaming state
function _M.new_stream_state(model)
    return {
        model = model or "unknown",
        response_id = gen_response_id(),
        seq = 0,
        response_created = false,
        next_output_index = 0,
        open = nil,          -- the open item: {kind, id, output_index, parts, ts}
        items = array(),     -- finished items, in output order
        think = think.new(),
        tools = {},          -- [the instance's tool call index] = tool state
        tool_order = {},
        kept = 0,            -- bytes of text kept for the done events
        usage = {input_tokens = 0, output_tokens = 0, total_tokens = 0},
        finish_reason = nil,
        error = nil,         -- {code, message}: the stream ends with an error event
    }
end

--- Build a stream event
local function stream_event(state, event_type, extra)
    state.seq = state.seq + 1
    local evt = {
        type = event_type,
        event_id = string.format("evt_%s_%04x", state.response_id, state.seq),
        response_id = state.response_id,
        sequence_number = state.seq,
    }
    if extra then
        for k, v in pairs(extra) do
            evt[k] = v
        end
    end
    return "event: " .. event_type .. "\ndata: " .. cjson.encode(evt) .. "\n\n"
end

local function fail(state, code, message)
    if not state.error then
        state.error = { code = code, message = text_safe.utf8(message, MAX_ERROR_MESSAGE) }
    end
end

local function keep(state, text)
    state.kept = state.kept + #text
    if state.kept > MAX_STREAM_STATE then
        fail(state, "api_error", "the answer is larger than the proxy keeps ("
             .. MAX_STREAM_STATE .. " bytes)")
        return false
    end
    return true
end

-- Finish the open item: its done events, and the item in the output. A
-- function call is finished only when its arguments are a JSON object (a client
-- may run it as soon as it is done); otherwise the stream fails and false is
-- returned.
local function close_item(state, events)
    local open = state.open
    if not open then
        return true
    end
    local text = table.concat(open.parts)
    local arguments
    if open.kind == "function_call" then
        arguments = object_text(text)
        if not arguments then
            fail(state, "api_error", "the arguments of tool call " .. open.ts.position .. " ('"
                 .. open.ts.name .. "') are not a JSON object"
                 .. (state.finish_reason == "length"
                     and " (the answer was cut off at max_output_tokens)" or ""))
            return false
        end
    end
    state.open = nil
    local item
    if open.kind == "reasoning" then
        events[#events + 1] = stream_event(state, "response.reasoning_text.done", {
            item_id = open.id, output_index = open.output_index, text = text,
        })
        item = reasoning_item(open.id, "completed", text)
    elseif open.kind == "message" then
        events[#events + 1] = stream_event(state, "response.output_text.done", {
            item_id = open.id, output_index = open.output_index, content_index = 0, text = text,
        })
        events[#events + 1] = stream_event(state, "response.content_part.done", {
            item_id = open.id, output_index = open.output_index, content_index = 0,
            part = {type = "output_text", text = text, annotations = array()},
        })
        item = message_item(open.id, "completed", text)
    else
        local ts = open.ts
        events[#events + 1] = stream_event(state, "response.function_call_arguments.done", {
            item_id = open.id, output_index = open.output_index, call_id = ts.id,
            name = ts.name, arguments = arguments,
        })
        item = call_item(open.id, "completed", ts.id, ts.name, arguments)
    end
    events[#events + 1] = stream_event(state, "response.output_item.done", {
        output_index = open.output_index, item = item,
    })
    state.items[#state.items + 1] = item
    return true
end

-- Add an output item (the open one is finished first); nil when the stream has
-- failed.
local function open_item(state, events, kind, ts)
    if not close_item(state, events) then
        return nil
    end
    local open = { kind = kind, id = gen_item_id(), output_index = state.next_output_index,
                   parts = {}, ts = ts }
    state.next_output_index = state.next_output_index + 1
    state.open = open
    local item
    if kind == "reasoning" then
        item = reasoning_item(open.id, "in_progress", "")
    elseif kind == "message" then
        item = message_item(open.id, "in_progress", nil)
    else
        item = call_item(open.id, "in_progress", ts.id, ts.name, "")
    end
    events[#events + 1] = stream_event(state, "response.output_item.added", {
        output_index = open.output_index, item = item,
    })
    if kind == "message" then
        events[#events + 1] = stream_event(state, "response.content_part.added", {
            item_id = open.id, output_index = open.output_index, content_index = 0,
            part = {type = "output_text", text = "", annotations = array()},
        })
    end
    return open
end

local function emit_pieces(state, events, pieces)
    for _, piece in ipairs(pieces) do
        local kind, text = piece[1], piece[2]
        if kind == "thinking_start" then
            if not open_item(state, events, "reasoning") then
                return
            end
        elseif kind == "thinking" or kind == "text" then
            local wanted = kind == "thinking" and "reasoning" or "message"
            if (not state.open or state.open.kind ~= wanted)
                    and not open_item(state, events, wanted) then
                return
            end
            if not keep(state, text) then
                return
            end
            local open = state.open
            open.parts[#open.parts + 1] = text
            if wanted == "reasoning" then
                events[#events + 1] = stream_event(state, "response.reasoning_text.delta", {
                    item_id = open.id, output_index = open.output_index, delta = text,
                })
            else
                events[#events + 1] = stream_event(state, "response.output_text.delta", {
                    item_id = open.id, output_index = open.output_index, content_index = 0,
                    delta = text,
                })
            end
        elseif kind == "thinking_end" then
            if state.open and state.open.kind == "reasoning" then
                close_item(state, events)
            end
        end
    end
end

local function tool_delta(state, events, position, tc)
    if type(tc) ~= "table" then
        return
    end
    local idx = num(tc.index) or (position - 1)
    local ts = state.tools[idx]
    if not ts then
        ts = { pending = {}, started = false, position = #state.tool_order + 1 }
        state.tools[idx] = ts
        state.tool_order[#state.tool_order + 1] = ts
    end
    local fn = tbl(tc["function"]) or {}
    if not ts.started then
        ts.id = str(tc.id) or ts.id
        ts.name = str(fn.name) or ts.name
    end
    local args = fn.arguments
    if type(args) == "table" then
        -- An object instead of text (buffered mode passes the instance's own).
        args = object_text(args)
        if not args then
            fail(state, "api_error", "the arguments of tool call " .. ts.position
                 .. " are not a JSON object")
            return
        end
    elseif args == cjson.null then
        args = nil
    elseif args ~= nil and type(args) ~= "string" then
        fail(state, "api_error", "the arguments of tool call " .. ts.position
             .. " are not a JSON object")
        return
    end
    if args and not ts.nonspace then
        -- Leading whitespace is not sent, so blank arguments stay "" ({}).
        args = args:gsub("^%s+", "")
        ts.nonspace = args ~= ""
    end
    if args == "" then
        args = nil
    end
    if args and not keep(state, args) then
        return
    end

    if not ts.started then
        if args then
            ts.pending[#ts.pending + 1] = args
        end
        if ts.id and ts.name then
            ts.started = true
            ts.item = open_item(state, events, "function_call", ts)
            if not ts.item then
                return
            end
            if #ts.pending > 0 then
                local text = table.concat(ts.pending)
                ts.pending = nil
                ts.item.parts[1] = text
                events[#events + 1] = stream_event(state, "response.function_call_arguments.delta", {
                    item_id = ts.item.id, output_index = ts.item.output_index, call_id = ts.id,
                    delta = text,
                })
            end
        end
    elseif args then
        if state.open ~= ts.item then
            fail(state, "api_error", "the instance's tool calls arrived interleaved, which "
                 .. "the Responses API stream cannot represent")
            return
        end
        ts.item.parts[#ts.item.parts + 1] = args
        events[#events + 1] = stream_event(state, "response.function_call_arguments.delta", {
            item_id = ts.item.id, output_index = ts.item.output_index, call_id = ts.id,
            delta = args,
        })
    end
end

--- Process a single OpenAI streaming chunk, return array of Responses SSE event strings
function _M.stream_chunk_from_openai(state, chunk_line)
    local events = {}
    if state.error then
        return events
    end

    -- A data line ("data: {...}") or the JSON itself; the stream reader has
    -- already trimmed it.
    local json_str = chunk_line
    if json_str:sub(1, 6) == "data: " then
        json_str = json_str:sub(7)
    end
    if json_str == "[DONE]" or json_str == "" then
        return events
    end

    local chunk = cjson.decode(json_str)
    if type(chunk) ~= "table" then
        return events
    end

    if chunk.error ~= nil and chunk.error ~= cjson.null then
        local err = chunk.error
        local message = type(err) == "table" and (str(err.message) or cjson.encode(err))
            or tostring(str(err) or cjson.encode(err))
        fail(state, type(err) == "table" and str(err.type) or "api_error",
             "the instance reported an error: " .. (message or "?"))
        return events
    end

    -- Emit response.created on first chunk
    if not state.response_created then
        state.response_created = true
        state.model = str(chunk.model) or state.model
        events[#events + 1] = stream_event(state, "response.created", {
            response = {
                id = state.response_id,
                object = "response",
                status = "in_progress",
                model = state.model,
                output = array(),
                usage = state.usage,
                created_at = math.floor(ngx.now()),
            },
        })
    end

    -- Track usage
    local usage = tbl(chunk.usage)
    if usage then
        state.usage.input_tokens = num(usage.prompt_tokens) or state.usage.input_tokens
        state.usage.output_tokens = num(usage.completion_tokens) or state.usage.output_tokens
        state.usage.total_tokens = state.usage.input_tokens + state.usage.output_tokens
    end

    local choice = tbl(tbl(chunk.choices) and chunk.choices[1])
    if not choice then
        return events
    end
    local delta = tbl(choice.delta) or {}

    local content = str(delta.content)
    if content and content ~= "" then
        emit_pieces(state, events, state.think:feed(content))
        if state.error then
            return events
        end
    end

    local calls = tbl(delta.tool_calls)
    if calls then
        for position, tc in ipairs(calls) do
            tool_delta(state, events, position, tc)
            if state.error then
                return events
            end
        end
    end

    if str(choice.finish_reason) then
        state.finish_reason = choice.finish_reason
    end
    return events
end

--- An error event in the stream's numbering (the stream ends without
-- response.completed).
function _M.stream_error(state, code, message)
    return stream_event(state, "error", { code = code, message = message, param = cjson.null })
end

--- Finalize the stream: the closing events, or an error event
function _M.stream_end(state)
    local events = {}
    if not state.error then
        emit_pieces(state, events, state.think:finish())
        if not state.finish_reason then
            fail(state, "e2e_stream_incomplete", "the answer ended without a finish reason")
        end
    end
    if not state.error then
        for _, ts in ipairs(state.tool_order) do
            if not ts.started then
                fail(state, "api_error", "tool call " .. ts.position .. " has no id or name")
                break
            end
        end
    end
    local status, details = map_status(state.finish_reason)
    if not state.error and not status then
        fail(state, "api_error", "the answer ended with finish_reason '"
             .. tostring(state.finish_reason) .. "'")
    end
    if not state.error then
        close_item(state, events)  -- checks the last call's arguments
    end
    if state.error then
        return { _M.stream_error(state, state.error.code, state.error.message) }
    end

    local final_response = {
        id = state.response_id,
        object = "response",
        status = status,
        incomplete_details = details,
        model = state.model,
        output = state.items,
        usage = state.usage,
        created_at = math.floor(ngx.now()),
    }
    events[#events + 1] = stream_event(state,
        status == "incomplete" and "response.incomplete" or "response.completed",
        { response = final_response })
    return events
end

return _M
