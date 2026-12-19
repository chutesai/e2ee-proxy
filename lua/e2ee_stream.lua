--
-- e2ee_stream.lua - reading an E2E v1 stream from the relay
--
-- The relay's stream is SSE lines. Only two kinds are used:
--   data: {"e2e_init": "<base64 ML-KEM ciphertext>"}   exactly once, first
--   data: {"e2e": "<base64 nonce || ciphertext || tag>"}
-- Anything else the relay sends (plaintext usage, error text, comments) is
-- ignored and counted: it is not authenticated, so it never reaches the client.
-- Lines that carry nothing sealed are bounded: at most MAX_EXTRA_LINES plus
-- EXTRA_LINES_PER_CHUNK per sealed chunk, at most MAX_EXTRA_BYTES in all, and
-- none after MAX_IDLE_SECONDS without a sealed line; past that the stream ends
-- with an error.
--
-- A decrypted chunk carries the instance's own SSE text (OpenAI-shaped events
-- and its "data: [DONE]"). The reader:
--   - refuses a chunk before e2e_init, a second e2e_init, a chunk that does not
--     open, and a repeated chunk (same nonce);
--   - applies the usage rules: usage is removed from every event that has
--     choices unless the client asked for continuous usage
--     (stream_options.include_usage and continuous_usage_stats), and the
--     usage-only event is kept only if the client asked for it
--     (stream_options.include_usage). Usage is removed from the event's text,
--     which is otherwise sent exactly as the instance wrote it;
--   - ends the client's stream with [DONE] only when every choice (n of them)
--     has had a finish_reason (without a given n, the instance's sealed [DONE]
--     alone completes a stream that carried no choices); a stream that stops
--     before that ends with an e2e_stream_incomplete error;
--   - stops reading when the client has gone away.
--
-- v1 chunks carry no sequence number, so the relay decides which chunks inside a
-- choice arrive and in what order (also before a sealed [DONE] it forwards);
-- E2EE_STREAM_MODE=buffered seals the whole answer as one piece.
--

local cjson = require("cjson.safe").new()
cjson.decode_array_with_array_mt(true)
cjson.encode_number_precision(16)
local crypto = require("e2ee_crypto")
local json = require("e2ee_json")
local text = require("e2ee_text")

local _M = {}
local Reader = {}
Reader.__index = Reader

local NONCE_SIZE = 12
-- The longest line (relay or decrypted) kept while waiting for its end.
local MAX_LINE = 8 * 1024 * 1024
_M.MAX_LINE = MAX_LINE
-- Relay lines that carry nothing sealed (blank separators included).
local MAX_EXTRA_LINES = 1024
local EXTRA_LINES_PER_CHUNK = 4
local MAX_EXTRA_BYTES = 16 * 1024 * 1024
-- The proxy's read timeout: no longer between two sealed lines.
local MAX_IDLE_SECONDS = 300

local function trim_right(s)
    local last = #s
    while last > 0 do
        local b = s:byte(last)
        if b ~= 32 and b ~= 9 and b ~= 10 and b ~= 13 then
            break
        end
        last = last - 1
    end
    return s:sub(1, last)
end

local function trim(s)
    local first = 1
    while first <= #s do
        local b = s:byte(first)
        if b ~= 32 and b ~= 9 then
            break
        end
        first = first + 1
    end
    return trim_right(s:sub(first))
end
_M.trim_right = trim_right

--- A reader for one stream.
-- @param response_sk  the request's response secret key
-- @param opts  include_usage, continuous_usage (booleans), choices (the request's n:
--              that many choices must finish; without it, 1 when the stream
--              carries choices);
--              on_event(data_text) for each event to send (returns false when the
--              client is gone); on_end(err) once, unless the client is gone
function _M.new(response_sk, opts)
    return setmetatable({
        sk = response_sk,
        include_usage = opts.include_usage == true,
        continuous_usage = opts.include_usage == true and opts.continuous_usage == true,
        choices = math.max(1, tonumber(opts.choices) or 1),
        -- The request's n was given: the stream must carry that many choices.
        expect_choices = opts.choices ~= nil,
        on_event = opts.on_event,
        on_end = opts.on_end,
        key = nil,
        seen = {},
        plain = "",
        ignored = 0,
        extra_lines = 0,
        extra_bytes = 0,
        progress_at = ngx.now(),
        dropped = 0,
        chunks = 0,
        open_choices = {},
        finished_choices = {},
        sealed_done = false,
        ended = false,
        aborted = false,
    }, Reader)
end

--- The usage rules and the number of choices from a request body (a decoded table).
-- @return include_usage, continuous_usage, choices
function _M.usage_options(request)
    if type(request) ~= "table" then
        return false, false, 1
    end
    local n = math.floor(tonumber(request.n) or 1)
    local options = request.stream_options
    if type(options) ~= "table" then
        return false, false, n
    end
    return options.include_usage == true, options.continuous_usage_stats == true, n
end

function Reader:fail(kind, message)
    if self.ended then return end
    self.ended = true
    self.failed = kind
    self.on_end({ type = kind, message = message })
end

function Reader:finish()
    if self.ended then return end
    self.ended = true
    self.on_end(nil)
end

-- The client is gone: stop without sending anything more.
function Reader:abort()
    self.ended = true
    self.aborted = true
end

function Reader:send(data)
    if self.on_event(data) == false then
        self:abort()
    end
end

-- Every choice the request asked for has finished.
function Reader:complete()
    local finished = 0
    for index in pairs(self.open_choices) do
        if not self.finished_choices[index] then
            return false
        end
        finished = finished + 1
    end
    return finished >= self.choices
end

--- One event of the instance's own (decrypted) SSE text.
function Reader:event_line(line)
    if self.ended then return end
    line = trim_right(line)
    if line:sub(1, 5) ~= "data:" then
        return  -- blank separators, comments, "event:" lines
    end
    local data = trim(line:sub(6))
    if data == "" then
        return
    end
    if data == "[DONE]" then
        self.sealed_done = true
        if (self.expect_choices or next(self.open_choices) ~= nil) and not self:complete() then
            -- A sealed [DONE] before every choice the request asked for has
            -- finished (or before any arrived) is not a complete answer.
            return self:fail("e2e_stream_incomplete",
                             "the stream ended before every choice finished")
        end
        return self:finish()
    end
    local event = cjson.decode(data)
    if type(event) ~= "table" then
        self.dropped = self.dropped + 1  -- not an event of the API: never sent
        return
    end
    local choices = event.choices
    if type(choices) == "table" and #choices > 0 then
        for position, choice in ipairs(choices) do
            if type(choice) == "table" then
                local index = tonumber(choice.index) or (position - 1)
                self.open_choices[index] = true
                if type(choice.finish_reason) == "string" then
                    self.finished_choices[index] = true
                end
            end
        end
        if event.usage ~= nil and not self.continuous_usage then
            local without = json.rewrite(data, { usage = false })
            if not without then
                event.usage = nil
                without = cjson.encode(event)
            end
            if not without then
                self.dropped = self.dropped + 1
                return
            end
            data = without
        end
    elseif event.usage ~= nil then
        -- The usage-only event (include_usage).
        if not self.include_usage then
            return
        end
    end
    self:send(data)
end

--- Decrypted text: one or more complete or partial SSE lines.
function Reader:plaintext(text)
    local plain = self.plain .. text
    local start_at = 1
    while not self.ended do
        local pos = plain:find("\n", start_at, true)
        if not pos then break end
        self:event_line(plain:sub(start_at, pos - 1))
        start_at = pos + 1
    end
    self.plain = plain:sub(start_at)
    if #self.plain > MAX_LINE then
        return self:fail("e2e_stream_error", "a decrypted line is too long")
    end
end

-- A relay line that carries nothing sealed; false when the stream has ended
-- for carrying too many of them.
function Reader:extra(line, ignored)
    if ignored then
        self.ignored = self.ignored + 1
    end
    self.extra_lines = self.extra_lines + 1
    self.extra_bytes = self.extra_bytes + #line
    if self.extra_lines > MAX_EXTRA_LINES + EXTRA_LINES_PER_CHUNK * self.chunks
            or self.extra_bytes > MAX_EXTRA_BYTES then
        self:fail("e2e_stream_error", "too many relay lines that are not part of the stream")
        return false
    end
    if ngx.now() - self.progress_at > MAX_IDLE_SECONDS then
        self:fail("e2e_stream_incomplete", "no stream content for " .. MAX_IDLE_SECONDS
                  .. " seconds")
        return false
    end
    return true
end

--- One line of the relay's stream (without its newline).
function Reader:relay_line(line)
    if self.ended then return end
    line = trim_right(line)
    if line == "" then
        self:extra(line, false)
        return
    end
    if line:sub(1, 5) ~= "data:" then
        self:extra(line, true)
        return
    end
    local event = cjson.decode(trim(line:sub(6)))
    if type(event) ~= "table" then
        self:extra(line, true)
        return
    end
    if event.e2e_error ~= nil then
        -- The relay's own (unauthenticated) error text: logged (escaped), never sent.
        local message = event.e2e_error
        if type(message) ~= "string" then
            message = cjson.encode(message) or "?"
        end
        ngx.log(ngx.NOTICE, "relay stream error text: ", text.log(message, 300))
    end
    if event.e2e_init ~= nil then
        if self.key then
            return self:fail("e2e_stream_error", "the stream started twice")
        end
        local key, err = crypto.decrypt_stream_init(self.sk, event.e2e_init)
        if not key then
            return self:fail("e2e_stream_error", "stream init failed: " .. (err or "unknown"))
        end
        self.key = key
        self.progress_at = ngx.now()
    elseif event.e2e ~= nil then
        if not self.key then
            return self:fail("e2e_stream_error", "a chunk came before the stream started")
        end
        local raw = type(event.e2e) == "string" and ngx.decode_base64(event.e2e)
        if not raw or #raw < NONCE_SIZE + 16 then
            return self:fail("e2e_stream_error", "malformed stream chunk")
        end
        local nonce = raw:sub(1, NONCE_SIZE)
        if self.seen[nonce] then
            return self:fail("e2e_stream_error", "a stream chunk was repeated")
        end
        self.seen[nonce] = true
        local plaintext, err = crypto.open(self.key, raw)
        if not plaintext then
            return self:fail("e2e_stream_error", "chunk decryption failed: " .. (err or "unknown"))
        end
        self.chunks = self.chunks + 1
        self.progress_at = ngx.now()
        self:plaintext(plaintext)
    else
        self:extra(line, true)
    end
end

--- The relay's stream has ended (or broke off).
function Reader:close(read_error)
    if self.ended then return end
    if self.plain ~= "" then
        self:event_line(self.plain)
        self.plain = ""
        if self.ended then return end
    end
    if self:complete() then
        return self:finish()
    end
    self:fail("e2e_stream_incomplete", read_error
        and ("the stream broke off before the model finished: " .. read_error)
        or "the stream ended before the model finished")
end

--- SSE events for a complete (non-streaming) answer, as a stream would carry them:
-- the buffered mode. Chat completions become a role/content/tool-call event, a
-- finish event and a usage event; other answers are sent as one event.
function _M.synthesize(answer_text)
    local answer = cjson.decode(answer_text)
    if type(answer) ~= "table" or type(answer.choices) ~= "table" then
        return nil, "the answer is not a completion"
    end
    local events = {}
    local base = { id = answer.id, created = answer.created, model = answer.model,
                   system_fingerprint = answer.system_fingerprint }
    local function event(fields)
        local value = {}
        for k, v in pairs(base) do value[k] = v end
        for k, v in pairs(fields) do value[k] = v end
        events[#events + 1] = cjson.encode(value)
    end

    if answer.object == "chat.completion" then
        local deltas, finishes = {}, {}
        for i, choice in ipairs(answer.choices) do
            local message = type(choice.message) == "table" and choice.message or {}
            local delta = { role = message.role or "assistant" }
            for _, field in ipairs({ "content", "reasoning_content", "reasoning", "refusal" }) do
                if message[field] ~= nil then delta[field] = message[field] end
            end
            if type(message.tool_calls) == "table" and #message.tool_calls > 0 then
                local calls = setmetatable({}, cjson.array_mt)
                for index, call in ipairs(message.tool_calls) do
                    calls[#calls + 1] = { index = index - 1, id = call.id, type = call.type,
                                          ["function"] = call["function"] }
                end
                delta.tool_calls = calls
            end
            local index = choice.index or (i - 1)
            deltas[#deltas + 1] = { index = index, delta = delta, logprobs = choice.logprobs,
                                    finish_reason = cjson.null }
            finishes[#finishes + 1] = { index = index,
                                        finish_reason = type(choice.finish_reason) == "string"
                                            and choice.finish_reason or "stop" }
        end
        event({ object = "chat.completion.chunk", choices = setmetatable(deltas, cjson.array_mt) })
        for _, finish in ipairs(finishes) do
            finish.delta = cjson.decode("{}")
        end
        event({ object = "chat.completion.chunk", choices = setmetatable(finishes, cjson.array_mt) })
        if answer.usage ~= nil then
            event({ object = "chat.completion.chunk", choices = setmetatable({}, cjson.array_mt),
                    usage = answer.usage })
        end
    else
        -- Text completions and other answers: the answer itself is the one event.
        local finished = false
        for _, choice in ipairs(answer.choices) do
            if type(choice) == "table" and type(choice.finish_reason) ~= "string" then
                choice.finish_reason = "stop"
            end
            finished = true
        end
        local usage = answer.usage
        answer.usage = nil
        events[#events + 1] = cjson.encode(answer)
        if usage ~= nil and finished then
            event({ object = answer.object, choices = setmetatable({}, cjson.array_mt),
                    usage = usage })
        end
    end
    return events
end

return _M
