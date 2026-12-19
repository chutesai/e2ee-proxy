-- Unit checks of lua/e2ee_stream.lua: the event rules and the buffered-mode synthesis.
--   resty -I lua tests/stream/stream_unit.lua   (E2EE_NATIVE_LIB names libe2ee.so)
local cjson = require("cjson.safe")
local stream = require("e2ee_stream")
local failures, passes = 0, 0
local function check(name, cond, detail)
    if cond then passes = passes + 1 else
        failures = failures + 1
        print("FAIL " .. name .. (detail ~= nil and (": " .. tostring(detail)) or ""))
    end
end

local function run(lines, opts)
    local out, ended = {}, "open"
    local reader = stream.new(nil, {
        include_usage = opts and opts.include_usage, continuous_usage = opts and opts.continuous,
        choices = opts and opts.n,
        on_event = function(data) out[#out + 1] = data end,
        on_end = function(problem) ended = problem and problem.type or "done" end,
    })
    for _, line in ipairs(lines) do reader:event_line(line) end
    reader:close()
    return out, ended
end

local chunk = '{"choices":[{"index":0,"delta":{"content":"a"},"finish_reason":null}],'
    .. '"usage":{"prompt_tokens":1}}'
local finish = '{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":1}}'
local usage = '{"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":2}}'

local out, ended = run({ "data: " .. chunk, "", "data: " .. finish, "data: " .. usage, "data: [DONE]" })
check("default: no usage anywhere", #out == 2 and not out[1]:find("usage") and not out[2]:find("usage"))
check("default: ends done", ended == "done")
out = run({ "data: " .. chunk, "data: " .. finish, "data: " .. usage }, { include_usage = true })
check("include_usage keeps only the usage event", #out == 3 and out[3]:find("completion_tokens")
      and not out[1]:find("usage"))
out = run({ "data: " .. chunk, "data: " .. finish }, { include_usage = true, continuous = true })
check("continuous usage stays on choice events", out[1] == chunk)
out = run({ "data: " .. chunk, "data: " .. finish }, { continuous = true })
check("continuous usage needs include_usage", not out[1]:find("usage"))
local _
_, ended = run({ "data: " .. chunk })
check("no finish and no [DONE]: incomplete", ended == "e2e_stream_incomplete")
_, ended = run({ "data: " .. chunk, "data: [DONE]" })
check("a sealed [DONE] before the finish_reason is incomplete", ended == "e2e_stream_incomplete", ended)
_, ended = run({ "data: " .. chunk, "data: " .. finish, "data: [DONE]" })
check("a sealed [DONE] after the finish_reason completes", ended == "done", ended)
_, ended = run({ 'data: {"object":"other"}', "data: [DONE]" })
check("without n, a sealed [DONE] completes a stream without choices", ended == "done", ended)
_, ended = run({ "data: " .. usage, "data: [DONE]" }, { n = 1 })
check("with n, a sealed [DONE] before any choice is incomplete", ended == "e2e_stream_incomplete", ended)
_, ended = run({ "data: " .. finish })
check("a finish_reason completes", ended == "done")
out = run({ "event: x", ": comment", "data: " .. finish })
check("event and comment lines are not sent", #out == 1)
local exact = '{"id":"c","choices":[{"index":0,"delta":{"content":"x \\u00e9","tool_calls":[]},'
    .. '"logprobs":{"content":[{"logprob":0.30000000000000004,"bytes":[]}]},"finish_reason":"stop"}],'
    .. '"usage":{"prompt_tokens":1},"seed":12345678901234567891}'
out = run({ "data: " .. exact })
check("usage removal keeps every other byte",
      out[1] == exact:gsub(',"usage":{"prompt_tokens":1}', ""), out[1])
out = run({ "data: " .. chunk, "data: not json at all", "data: " .. finish })
check("a data line that is not an event is not sent", #out == 2)

-- n > 1: complete only when every choice has finished.
local c0 = '{"choices":[{"index":0,"delta":{"content":"a"},"finish_reason":null}]}'
local c1 = '{"choices":[{"index":1,"delta":{"content":"b"},"finish_reason":null}]}'
local f0 = '{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}'
local f1 = '{"choices":[{"index":1,"delta":{},"finish_reason":"stop"}]}'
_, ended = run({ "data: " .. c0, "data: " .. c1, "data: " .. f0 }, { n = 2 })
check("n=2: one choice finished is incomplete", ended == "e2e_stream_incomplete", ended)
_, ended = run({ "data: " .. c0, "data: " .. c1, "data: " .. f0, "data: " .. f1 }, { n = 2 })
check("n=2: both finished is complete", ended == "done", ended)
_, ended = run({ "data: " .. c0, "data: " .. f0 }, { n = 2 })
check("n=2: a choice never seen is incomplete", ended == "e2e_stream_incomplete", ended)
_, ended = run({ "data: " .. c0, "data: " .. f0, "data: [DONE]" }, { n = 2 })
check("n=2: a sealed [DONE] without the second choice is incomplete",
      ended == "e2e_stream_incomplete", ended)

-- Gone client: no more events, no end.
local sent, ends = 0, 0
local reader = stream.new(nil, { on_event = function() sent = sent + 1; return false end,
                                 on_end = function() ends = ends + 1 end })
reader:event_line("data: " .. c0)
reader:event_line("data: " .. f0)
reader:close()
check("a gone client stops the stream", sent == 1 and ends == 0 and reader.aborted)

-- The buffered mode: a chat completion with reasoning and tool calls.
local events = stream.synthesize(cjson.encode({
    id = "chatcmpl-1", object = "chat.completion", created = 1, model = "m",
    choices = { { index = 0, finish_reason = "tool_calls", message = {
        role = "assistant", content = cjson.null, reasoning_content = "thinking",
        tool_calls = { { id = "call_1", type = "function",
                         ["function"] = { name = "ls", arguments = "{\"path\":\".\"}" } } } } } },
    usage = { prompt_tokens = 3, completion_tokens = 4, total_tokens = 7 },
}))
check("synthesis: three events", events and #events == 3, events and #events)
local first = cjson.decode(events[1])
check("synthesis: one delta with role, reasoning and the tool call",
      first.object == "chat.completion.chunk" and first.choices[1].delta.role == "assistant"
      and first.choices[1].delta.reasoning_content == "thinking"
      and first.choices[1].delta.tool_calls[1].index == 0
      and first.choices[1].delta.tool_calls[1]["function"].name == "ls"
      and first.choices[1].finish_reason == cjson.null)
local second = cjson.decode(events[2])
check("synthesis: the finish event", second.choices[1].finish_reason == "tool_calls"
      and events[2]:find('"delta":{}', 1, true) ~= nil, events[2])
local third = cjson.decode(events[3])
check("synthesis: the usage event", #third.choices == 0 and third.usage.total_tokens == 7
      and events[3]:find('"choices":[]', 1, true) ~= nil)
out, ended = run((function()
    local lines = {}
    for _, e in ipairs(events) do lines[#lines + 1] = "data: " .. e end
    lines[#lines + 1] = "data: [DONE]"
    return lines
end)(), { include_usage = true })
check("synthesis: runs through the event rules", #out == 3 and ended == "done")

local text = stream.synthesize(cjson.encode({ object = "text_completion", id = "c",
    choices = { { index = 0, text = "hi", finish_reason = "length" } }, usage = { total_tokens = 2 } }))
check("synthesis: a text completion is one event plus usage", text and #text == 2
      and cjson.decode(text[1]).choices[1].text == "hi")
check("synthesis: not a completion is refused", stream.synthesize('{"data": []}') == nil)

print(string.format("%d passed, %d failed", passes, failures))
if failures > 0 then os.exit(1) end
