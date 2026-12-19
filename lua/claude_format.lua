--
-- claude_format.lua - Claude Messages API <-> OpenAI Chat Completions translation
--
-- Requests: Messages API fields are mapped to chat completions; a field that
-- restricts the model and cannot be mapped (an unknown tool_choice) is refused
-- (nil and a message: the handler answers 400).
--
-- Answers: the instance's chat completion becomes a message.
--   - stop_reason: "stop" end_turn (tool_use when the answer has tool calls),
--     "length" max_tokens, "tool_calls" tool_use, "content_filter" refusal.
--   - A tool call's input is the instance's arguments text, unchanged (it must
--     be a JSON object, or empty for no input); a tool call without an id or
--     name, or with arguments that are not a JSON object, is an error (502 for
--     a complete answer; an error event in a stream), never an empty input.
--
-- Streams: each content block (thinking, text, each tool call) gets its own
-- index when it starts, and the open block is closed before the next starts.
-- A stream ends with message_delta and message_stop only when the instance
-- sent a finish_reason, every tool call is complete and no error came;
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
local json = require("e2ee_json")
local text_safe = require("e2ee_text")

local _M = {}

-- The most tool-call argument text one stream keeps (for the final check).
local MAX_STREAM_STATE = 16 * 1024 * 1024
local MAX_ERROR_MESSAGE = 4096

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

local function is_object(value)
    return type(value) == "table" and getmetatable(value) ~= cjson.array_mt
end

--- A tool call's arguments as the JSON text of an object, or nil:
--   - absent, null or blank: "{}";
--   - text that is exactly a JSON object (RFC 8259, valid UTF-8): the text as
--     it is (anything else, also text a lenient parser would read, is nil:
--     the client must not run a tool with arguments the model did not write);
--   - an object the instance sent as JSON (not text): encoded.
local function object_text(arguments)
    if arguments == nil or arguments == cjson.null
            or (type(arguments) == "string" and not arguments:find("%S")) then
        return "{}"
    end
    if type(arguments) == "table" then
        return is_object(arguments) and cjson.encode(arguments) or nil
    end
    if type(arguments) ~= "string" or not json.valid(arguments)
            or text_safe.utf8(arguments) ~= arguments then
        return nil
    end
    return is_object(cjson.decode(arguments)) and arguments or nil
end
_M._object_text = object_text

function _M.encode(value)
    return cjson.encode(value)
end

-- ============= Requests =============

local TOOL_CHOICE = { auto = "auto", any = "required", none = "none" }

--- tool_choice: {"type": "auto" | "any" | "none" | "tool", "name": ...,
-- "disable_parallel_tool_use": bool}; the bare strings "auto", "any" and "none"
-- are accepted too.
-- @return the chat-completions tool_choice (or nil), parallel_tool_calls (or
--         nil); or nil, nil, an error message
local function map_tool_choice(choice)
    if choice == nil or choice == cjson.null then
        return nil
    end
    if type(choice) == "string" then
        if TOOL_CHOICE[choice] then
            return TOOL_CHOICE[choice]
        end
        return nil, nil, "tool_choice '" .. choice .. "' is not supported"
    end
    if type(choice) ~= "table" then
        return nil, nil, "tool_choice must be an object"
    end
    local parallel
    if choice.disable_parallel_tool_use == true then
        parallel = false
    end
    local kind = str(choice.type)
    if kind and TOOL_CHOICE[kind] then
        return TOOL_CHOICE[kind], parallel
    end
    if kind == "tool" then
        local name = str(choice.name)
        if not name then
            return nil, nil, "tool_choice of type 'tool' needs a name"
        end
        return { type = "function", ["function"] = { name = name } }, parallel
    end
    return nil, nil, "tool_choice type '" .. tostring(kind) .. "' is not supported"
end

--- Convert Claude Messages API request to OpenAI Chat Completions request
-- @return the request table; or nil and an error message (a 400)
function _M.request_to_openai(claude_body)
    local messages = array()

    -- System prompt
    local system = claude_body.system
    if system ~= nil and system ~= cjson.null then
        local sys_text
        if type(system) == "string" then
            sys_text = system
        elseif type(system) == "table" then
            -- Array of content blocks - extract text blocks
            local parts = {}
            for _, block in ipairs(system) do
                if type(block) == "table" and block.type == "text" and str(block.text) then
                    parts[#parts + 1] = block.text
                end
            end
            sys_text = table.concat(parts, "\n")
        else
            return nil, "system must be a string or an array of blocks"
        end
        if sys_text ~= "" then
            messages[#messages + 1] = {role = "system", content = sys_text}
        end
    end

    -- Convert messages
    local input = claude_body.messages
    if input ~= nil and input ~= cjson.null and type(input) ~= "table" then
        return nil, "messages must be an array"
    end
    for _, msg in ipairs(tbl(input) or {}) do
        if type(msg) ~= "table" then
            return nil, "each message must be an object"
        end
        if type(msg.content) == "string" then
            messages[#messages + 1] = {role = msg.role, content = msg.content}
        elseif type(msg.content) == "table" then
            local err
            if msg.role == "user" then
                err = _M._convert_user_message(msg, messages)
            elseif msg.role == "assistant" then
                err = _M._convert_assistant_message(msg, messages)
            end
            if err then
                return nil, err
            end
        end
    end

    -- Build OpenAI request
    local oai = {
        model = claude_body.model,
        messages = messages,
        stream = claude_body.stream,
    }

    -- Parameter mapping
    if num(claude_body.max_tokens) then
        oai.max_tokens = claude_body.max_tokens
    end
    if num(claude_body.temperature) then
        oai.temperature = claude_body.temperature
    end
    if num(claude_body.top_p) then
        oai.top_p = claude_body.top_p
    end
    if num(claude_body.top_k) then
        oai.top_k = claude_body.top_k
    end
    if tbl(claude_body.stop_sequences) then
        oai.stop = claude_body.stop_sequences
    end
    if tbl(claude_body.metadata) then
        oai.metadata = claude_body.metadata
    end

    -- Tool choice
    local choice, parallel, err = map_tool_choice(claude_body.tool_choice)
    if err then
        return nil, err
    end
    oai.tool_choice = choice
    oai.parallel_tool_calls = parallel

    -- Tools
    local tools = tbl(claude_body.tools)
    if tools and #tools > 0 then
        oai.tools = array()
        for _, tool in ipairs(tools) do
            if type(tool) ~= "table" then
                return nil, "each tool must be an object"
            end
            oai.tools[#oai.tools + 1] = {
                type = "function",
                ["function"] = {
                    name = tool.name,
                    description = tool.description,
                    parameters = tool.input_schema,
                }
            }
        end
    end

    -- Thinking/extended thinking
    if tbl(claude_body.thinking) then
        oai.thinking = claude_body.thinking
    end

    return oai
end

--- An image block as a chat-completions image part; nil and an error message
-- when its source cannot be mapped
local function image_part(block)
    local source = tbl(block.source) or {}
    local url
    if source.type == "base64" and str(source.data) then
        url = "data:" .. (str(source.media_type) or "image/png") .. ";base64," .. source.data
    elseif source.type == "url" then
        url = str(source.url)
    end
    if not url then
        return nil, "an image block needs a base64 or url source"
    end
    return {type = "image_url", image_url = {url = url}}
end

--- Convert user message content blocks; an error message for a block that
-- cannot be mapped. Images in tool results go into the user message that
-- follows the tool messages (tool messages carry text only).
function _M._convert_user_message(msg, messages)
    local text_parts = {}
    local has_images = false
    local multipart = array()

    for _, block in ipairs(msg.content) do
        if type(block) == "string" then
            text_parts[#text_parts + 1] = block
            multipart[#multipart + 1] = {type = "text", text = block}
        elseif type(block) ~= "table" then
            -- not a content block
        elseif block.type == "text" then
            if str(block.text) then
                text_parts[#text_parts + 1] = block.text
                multipart[#multipart + 1] = {type = "text", text = block.text}
            end
        elseif block.type == "image" then
            has_images = true
            local part, err = image_part(block)
            if not part then
                return err
            end
            multipart[#multipart + 1] = part
        elseif block.type == "tool_result" then
            -- tool_result blocks become separate tool messages
            local content_text
            if type(block.content) == "string" then
                content_text = block.content
            elseif type(block.content) == "table" then
                local parts = {}
                for _, part in ipairs(block.content) do
                    if type(part) == "string" then
                        parts[#parts + 1] = part
                    elseif type(part) == "table" and part.type == "text" then
                        parts[#parts + 1] = str(part.text) or ""
                    elseif type(part) == "table" and part.type == "image" then
                        local image, err = image_part(part)
                        if not image then
                            return err
                        end
                        has_images = true
                        multipart[#multipart + 1] = image
                    else
                        return "tool_result content of type '"
                            .. tostring(type(part) == "table" and part.type or type(part))
                            .. "' is not supported"
                    end
                end
                content_text = table.concat(parts, "\n")
            else
                content_text = ""
            end
            messages[#messages + 1] = {
                role = "tool",
                content = content_text,
                tool_call_id = block.tool_use_id,
            }
        else
            return "content blocks of type '" .. tostring(block.type) .. "' are not supported"
        end
    end

    -- Add the user content (if any text/image blocks exist)
    if has_images then
        messages[#messages + 1] = {role = "user", content = multipart}
    elseif #text_parts > 0 then
        messages[#messages + 1] = {role = "user", content = table.concat(text_parts, "\n")}
    end
end

--- Convert assistant message content blocks; an error message for a block that
-- cannot be mapped (redacted thinking is left out: it carries nothing readable)
function _M._convert_assistant_message(msg, messages)
    local content_str = ""
    local tool_calls = array()

    for _, block in ipairs(msg.content) do
        if type(block) ~= "table" then
            -- not a content block
        elseif block.type == "thinking" and str(block.thinking) then
            content_str = "<think>" .. block.thinking .. "</think>" .. content_str
        elseif block.type == "text" then
            content_str = content_str .. (str(block.text) or "")
        elseif block.type == "tool_use" then
            local args = block.input
            if type(args) == "table" then
                args = cjson.encode(args)
            end
            tool_calls[#tool_calls + 1] = {
                id = block.id,
                type = "function",
                ["function"] = {
                    name = block.name,
                    arguments = str(args) or "{}",
                }
            }
        elseif block.type ~= "redacted_thinking" and block.type ~= "thinking" then
            return "content blocks of type '" .. tostring(block.type) .. "' are not supported"
        end
    end

    local oai_msg = {role = "assistant", content = content_str}
    if #tool_calls > 0 then
        oai_msg.tool_calls = tool_calls
    end
    messages[#messages + 1] = oai_msg
end

-- ============= Answers =============

-- finish_reason values that end an answer normally.
local NORMAL_END = { stop = true, eos = true, eos_token = true, stop_sequence = true }

--- Map OpenAI finish_reason to Claude stop_reason; nil for a finish_reason that
-- does not say the answer ended normally (abort, error, or one this proxy does
-- not know): the caller reports an error. A complete answer without a
-- finish_reason (nil) ended normally.
local function map_stop_reason(finish_reason, has_tools)
    if finish_reason == "length" then
        return "max_tokens"
    elseif finish_reason == "tool_calls" or finish_reason == "function_call" then
        return "tool_use"
    elseif finish_reason == "content_filter" then
        return "refusal"
    elseif finish_reason ~= nil and not NORMAL_END[finish_reason] then
        return nil
    elseif has_tools then
        return "tool_use"
    end
    return "end_turn"
end
_M._map_stop_reason = map_stop_reason

local function usage_of(usage)
    usage = tbl(usage) or {}
    return {
        input_tokens = num(usage.prompt_tokens) or 0,
        output_tokens = num(usage.completion_tokens) or 0,
    }
end

local function random_hex()
    return require("resty.string").to_hex(require("resty.random").bytes(8))
end

local function message_id(id)
    if type(id) == "string" or type(id) == "number" then
        return "msg_" .. id
    end
    return "msg_" .. ngx.now()
end

--- Convert OpenAI Chat Completion response to Claude Messages response (non-streaming)
-- @return the answer's JSON text; or nil and an error message (a 502)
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
    local content_blocks = array()

    -- A leading <think>...</think> is the thinking block.
    local thinking, text = think.split(str(message.content) or "")
    if thinking then
        content_blocks[#content_blocks + 1] = {type = "thinking", thinking = thinking}
    end
    if text ~= "" then
        content_blocks[#content_blocks + 1] = {type = "text", text = text}
    end

    -- Tool calls: the input is the arguments text as the instance wrote it,
    -- placed into the encoded answer (placeholders below).
    local inputs = {}
    local calls = tbl(message.tool_calls) or {}
    for position, tc in ipairs(calls) do
        local fn = tbl(type(tc) == "table" and tc["function"])
        local id, name = str(type(tc) == "table" and tc.id), fn and str(fn.name)
        if not id or not name then
            return nil, "tool call " .. position .. " of the instance's answer has no id or name"
        end
        local input = object_text(fn.arguments)
        if not input then
            return nil, "the arguments of tool call " .. position .. " ('" .. name
                .. "') are not a JSON object"
                .. (choice.finish_reason == "length" and " (the answer was cut off at max_tokens)"
                    or "")
        end
        local marker = "e2ee-input-" .. position .. "-" .. random_hex()
        inputs[#inputs + 1] = { marker = marker, text = input }
        content_blocks[#content_blocks + 1] = {
            type = "tool_use",
            id = id,
            name = name,
            input = marker,
        }
    end

    -- If no content at all, add empty text block
    if #content_blocks == 0 then
        content_blocks[#content_blocks + 1] = {type = "text", text = ""}
    end

    local finish_reason = str(choice.finish_reason)
    local stop_reason = map_stop_reason(finish_reason, #inputs > 0)
    if not stop_reason then
        return nil, "the instance's answer ended with finish_reason '" .. finish_reason .. "'"
    end

    local encoded = cjson.encode({
        id = message_id(resp.id),
        type = "message",
        role = "assistant",
        content = content_blocks,
        model = model or str(resp.model) or "unknown",
        stop_reason = stop_reason,
        stop_sequence = cjson.null,
        usage = usage_of(resp.usage),
    })
    if not encoded then
        return nil, "the answer could not be encoded"
    end
    -- Each marker appears exactly once, unescaped: as its tool_use input.
    for _, input in ipairs(inputs) do
        local quoted = '"' .. input.marker .. '"'
        local from, to = encoded:find(quoted, 1, true)
        if not from or encoded:find(quoted, to + 1, true) then
            return nil, "the answer could not be encoded"
        end
        encoded = encoded:sub(1, from - 1) .. input.text .. encoded:sub(to + 1)
    end
    return encoded
end

-- ============= Streaming =============

--- Create new streaming state
function _M.new_stream_state(model)
    return {
        model = model or "unknown",
        message_started = false,
        next_index = 0,           -- the next content block's index
        open = nil,               -- the open block: {index, kind = "thinking" | "text" | "tool"}
        think = think.new(),
        tools = {},               -- [the instance's tool call index] = tool state
        tool_order = {},          -- tool states in the order they first appeared
        kept = 0,                 -- bytes of argument text kept
        usage = {input_tokens = 0, output_tokens = 0},
        finish_reason = nil,
        error = nil,              -- {type, message}: the stream ends with an error event
    }
end

--- Emit a Claude SSE event
local function sse_event(event_type, data)
    return "event: " .. event_type .. "\ndata: " .. cjson.encode(data) .. "\n\n"
end

local function fail(state, error_type, message)
    if not state.error then
        state.error = { type = error_type, message = text_safe.utf8(message, MAX_ERROR_MESSAGE) }
    end
end

-- Close the open block. A tool call's block is closed only when its arguments
-- are a JSON object (a client may run the tool as soon as the block closes);
-- otherwise the stream fails and false is returned.
local function close_block(state, events)
    local open = state.open
    if not open then
        return true
    end
    if open.kind == "tool" and not object_text(table.concat(open.ts.parts)) then
        fail(state, "api_error", "the arguments of tool call " .. open.ts.position .. " ('"
             .. open.ts.name .. "') are not a JSON object"
             .. (state.finish_reason == "length" and " (the answer was cut off at max_tokens)"
                 or ""))
        return false
    end
    events[#events + 1] = sse_event("content_block_stop", {
        type = "content_block_stop",
        index = open.index,
    })
    state.open = nil
    return true
end

-- Start a block with the next index (the open one is closed first); nil when
-- the stream has failed.
local function open_block(state, events, kind, content_block, ts)
    if not close_block(state, events) then
        return nil
    end
    state.open = { index = state.next_index, kind = kind, ts = ts }
    state.next_index = state.next_index + 1
    events[#events + 1] = sse_event("content_block_start", {
        type = "content_block_start",
        index = state.open.index,
        content_block = content_block,
    })
    return state.open
end

local function delta_event(state, events, delta)
    events[#events + 1] = sse_event("content_block_delta", {
        type = "content_block_delta",
        index = state.open.index,
        delta = delta,
    })
end

-- Thinking and text pieces (lua/e2ee_think.lua) as blocks and deltas.
local function emit_pieces(state, events, pieces)
    for _, piece in ipairs(pieces) do
        local kind, text = piece[1], piece[2]
        if kind == "thinking_start" then
            if not open_block(state, events, "thinking", {type = "thinking", thinking = ""}) then
                return
            end
        elseif kind == "thinking" then
            if (not state.open or state.open.kind ~= "thinking")
                    and not open_block(state, events, "thinking",
                                       {type = "thinking", thinking = ""}) then
                return
            end
            delta_event(state, events, {type = "thinking_delta", thinking = text})
        elseif kind == "thinking_end" then
            if state.open and state.open.kind == "thinking" then
                close_block(state, events)
            end
        elseif kind == "text" then
            if (not state.open or state.open.kind ~= "text")
                    and not open_block(state, events, "text", {type = "text", text = ""}) then
                return
            end
            delta_event(state, events, {type = "text_delta", text = text})
        end
    end
end

local function keep(state, text)
    state.kept = state.kept + #text
    if state.kept > MAX_STREAM_STATE then
        fail(state, "api_error", "the tool calls are larger than the proxy keeps ("
             .. MAX_STREAM_STATE .. " bytes)")
        return false
    end
    return true
end

-- One tool-call delta.
local function tool_delta(state, events, position, tc)
    if type(tc) ~= "table" then
        return
    end
    local idx = num(tc.index) or (position - 1)
    local ts = state.tools[idx]
    if not ts then
        ts = { parts = {}, started = false, position = #state.tool_order + 1 }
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
    if args and args ~= "" then
        if not keep(state, args) then
            return
        end
        ts.parts[#ts.parts + 1] = args
    end

    if not ts.started then
        if ts.id and ts.name then
            ts.started = true
            ts.block = open_block(state, events, "tool", {
                type = "tool_use",
                id = ts.id,
                name = ts.name,
                input = {},
            }, ts)
            if not ts.block then
                return
            end
            if #ts.parts > 0 then
                delta_event(state, events, {type = "input_json_delta",
                                            partial_json = table.concat(ts.parts)})
            end
        end
    elseif args and args ~= "" then
        if state.open ~= ts.block then
            -- Its block is closed: the Messages API cannot carry it on.
            fail(state, "api_error", "the instance's tool calls arrived interleaved, which "
                 .. "the Messages API cannot represent")
            return
        end
        delta_event(state, events, {type = "input_json_delta", partial_json = args})
    end
end

--- Process a single OpenAI streaming chunk, return array of Claude SSE event strings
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

    -- An error object from the instance ends the stream with an error event.
    if chunk.error ~= nil and chunk.error ~= cjson.null then
        local err = chunk.error
        local message = type(err) == "table" and (str(err.message) or cjson.encode(err))
            or tostring(str(err) or cjson.encode(err))
        fail(state, type(err) == "table" and str(err.type) or "api_error",
             "the instance reported an error: " .. (message or "?"))
        return events
    end

    -- Emit message_start on first chunk
    if not state.message_started then
        state.message_started = true
        state.model = str(chunk.model) or state.model
        events[#events + 1] = sse_event("message_start", {
            type = "message_start",
            message = {
                id = message_id(chunk.id),
                type = "message",
                role = "assistant",
                content = array(),
                model = state.model,
                stop_reason = cjson.null,
                stop_sequence = cjson.null,
                usage = {input_tokens = state.usage.input_tokens, output_tokens = 0},
            }
        })
    end

    -- Track usage
    local usage = tbl(chunk.usage)
    if usage then
        state.usage.input_tokens = num(usage.prompt_tokens) or state.usage.input_tokens
        state.usage.output_tokens = num(usage.completion_tokens) or state.usage.output_tokens
    end

    local choice = tbl(tbl(chunk.choices) and chunk.choices[1])
    if not choice then
        return events
    end
    local delta = tbl(choice.delta) or {}

    -- Handle content delta
    local content = str(delta.content)
    if content and content ~= "" then
        emit_pieces(state, events, state.think:feed(content))
        if state.error then
            return events
        end
    end

    -- Handle tool calls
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

--- An error event (the stream ends without message_stop).
function _M.stream_error(error_type, message)
    return sse_event("error", {type = "error", error = {type = error_type, message = message}})
end

--- Finalize the stream, return closing events (or an error event)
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
    local stop_reason = map_stop_reason(state.finish_reason, #state.tool_order > 0)
    if not state.error and not stop_reason then
        fail(state, "api_error", "the answer ended with finish_reason '"
             .. tostring(state.finish_reason) .. "'")
    end
    if not state.error then
        close_block(state, events)  -- checks the last tool call's arguments
    end
    if state.error then
        -- No closing events: the client must not take the message as complete.
        return { _M.stream_error(state.error.type, state.error.message) }
    end

    -- message_delta with stop reason
    events[#events + 1] = sse_event("message_delta", {
        type = "message_delta",
        delta = {stop_reason = stop_reason, stop_sequence = cjson.null},
        usage = {input_tokens = state.usage.input_tokens, output_tokens = state.usage.output_tokens},
    })

    -- message_stop
    events[#events + 1] = sse_event("message_stop", {type = "message_stop"})

    return events
end

return _M
