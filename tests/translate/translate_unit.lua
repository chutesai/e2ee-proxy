-- Unit checks of the Messages and Responses translators (lua/claude_format.lua,
-- lua/responses_format.lua, lua/e2ee_think.lua):
--   resty -I lua tests/translate/translate_unit.lua
local cjson = require("cjson.safe")
local claude = require("claude_format")
local responses = require("responses_format")
local think = require("e2ee_think")
local failures, passes = 0, 0
local function check(name, cond, detail)
    if cond then passes = passes + 1 else
        failures = failures + 1
        print("FAIL " .. name .. (detail ~= nil and (": " .. tostring(detail)) or ""))
    end
end

-- Parse "event: x\ndata: {...}\n\n" strings into {event, data} pairs.
local function parse(events)
    local out = {}
    for _, evt in ipairs(events) do
        for name, data in evt:gmatch("event: ([%w%._]+)\ndata: ([^\n]*)\n\n") do
            out[#out + 1] = { event = name, data = cjson.decode(data), raw = data }
        end
    end
    return out
end

local function chunk(delta, finish, extra)
    local value = { id = "c1", object = "chat.completion.chunk", model = "m",
                    choices = { { index = 0, delta = delta or {}, finish_reason = finish or cjson.null } } }
    for k, v in pairs(extra or {}) do value[k] = v end
    return "data: " .. cjson.encode(value)
end

local function run(module, lines)
    local state = module.new_stream_state("m")
    local all = {}
    for _, line in ipairs(lines) do
        for _, evt in ipairs(module.stream_chunk_from_openai(state, line)) do all[#all + 1] = evt end
    end
    for _, evt in ipairs(module.stream_end(state)) do all[#all + 1] = evt end
    return parse(all), state
end

local function names(parsed)
    local out = {}
    for _, e in ipairs(parsed) do out[#out + 1] = e.event end
    return table.concat(out, ",")
end

local function call_start(i, id, name)
    return { tool_calls = { { index = i, id = id, type = "function",
                              ["function"] = { name = name, arguments = "" } } } }
end
local function call_args(i, args)
    return { tool_calls = { { index = i, ["function"] = { arguments = args } } } }
end

-- ---------------------------------------------------------------- Messages: blocks

-- Two parallel tool calls, then text: each block has its own index, closed before the next.
local two_calls = {
    chunk({ role = "assistant", content = "Let me look." }),
    chunk(call_start(0, "call_A", "read")), chunk(call_args(0, '{"path":')), chunk(call_args(0, '"a"}')),
    chunk(call_start(1, "call_B", "read")), chunk(call_args(1, '{"path":"b"}')),
    chunk({}, "tool_calls"),
}
local ev = run(claude, two_calls)
local starts, stops, open = {}, {}, nil
local order_ok = true
for _, e in ipairs(ev) do
    if e.event == "content_block_start" then
        if open ~= nil then order_ok = false end
        open = e.data.index
        starts[#starts + 1] = e.data.index .. ":" .. e.data.content_block.type
            .. (e.data.content_block.id and (":" .. e.data.content_block.id) or "")
    elseif e.event == "content_block_delta" then
        if e.data.index ~= open then order_ok = false end
    elseif e.event == "content_block_stop" then
        if e.data.index ~= open then order_ok = false end
        stops[#stops + 1] = e.data.index
        open = nil
    end
end
check("two tool calls: distinct indexes", table.concat(starts, " ") == "0:text 1:tool_use:call_A 2:tool_use:call_B",
      table.concat(starts, " "))
check("two tool calls: each block closed once, before the next starts",
      order_ok and table.concat(stops, ",") == "0,1,2", table.concat(stops, ","))
check("two tool calls: stop_reason tool_use", ev[#ev - 1].data.delta.stop_reason == "tool_use")
local args = {}
for _, e in ipairs(ev) do
    if e.event == "content_block_delta" and e.data.delta.type == "input_json_delta" then
        args[e.data.index] = (args[e.data.index] or "") .. e.data.delta.partial_json
    end
end
check("two tool calls: arguments per block", args[1] == '{"path":"a"}' and args[2] == '{"path":"b"}')

-- Text after a tool call opens a new block.
ev = run(claude, { chunk(call_start(0, "call_A", "ls")), chunk(call_args(0, "{}")),
                   chunk({ content = "done" }), chunk({}, "stop") })
check("text after a tool call: a new index", names(ev) ==
      "message_start,content_block_start,content_block_delta,content_block_stop,content_block_start,"
      .. "content_block_delta,content_block_stop,message_delta,message_stop", names(ev))
check("text after a tool call: index 1", ev[5].data.index == 1 and ev[5].data.content_block.type == "text")

-- Interleaved tool-call arguments cannot be represented: an error.
ev = run(claude, { chunk(call_start(0, "call_A", "a")), chunk(call_start(1, "call_B", "b")),
                   chunk(call_args(0, "{}")), chunk({}, "tool_calls") })
check("interleaved calls: an error event", ev[#ev].event == "error" and not names(ev):find("message_stop"))

-- ---------------------------------------------------------------- Messages: stop reasons

local function stop_reason(finish, lines)
    lines = lines or { chunk({ content = "x" }) }
    lines[#lines + 1] = chunk({}, finish)
    local parsed = run(claude, lines)
    return parsed[#parsed].event == "message_stop" and parsed[#parsed - 1].data.delta.stop_reason
        or parsed[#parsed].event
end
check("length is max_tokens", stop_reason("length") == "max_tokens")
check("content_filter is refusal", stop_reason("content_filter") == "refusal")
check("stop is end_turn", stop_reason("stop") == "end_turn")
check("length with a complete tool call stays max_tokens",
      stop_reason("length", { chunk(call_start(0, "c", "t")), chunk(call_args(0, '{"a":1}')) }) == "max_tokens")
check("a tool call cut by length is an error",
      stop_reason("length", { chunk(call_start(0, "c", "t")), chunk(call_args(0, '{"path":"/tmp/x","rec')) }) == "error")

-- ---------------------------------------------------------------- Messages: failures

ev = run(claude, { chunk({ content = "partial" }),
                   "data: " .. cjson.encode({ error = { type = "server_error", message = "boom" } }),
                   chunk({}, "stop") })
check("an error object ends with an error event", ev[#ev].event == "error"
      and ev[#ev].data.error.type == "server_error" and ev[#ev].data.error.message:find("boom")
      and not names(ev):find("message_stop"), names(ev))
ev = run(claude, { chunk({ content = "no finish" }) })
check("no finish_reason: an error event", ev[#ev].event == "error"
      and ev[#ev].data.error.type == "e2e_stream_incomplete")
ev = run(claude, { chunk({ tool_calls = { { index = 0, ["function"] = { arguments = "{}" } } } }), chunk({}, "tool_calls") })
check("a tool call without id or name: an error event", ev[#ev].event == "error")

-- ---------------------------------------------------------------- Messages: JSON null and types

local ok, res = pcall(run, claude, {
    'data: {"choices":null}', 'data: {"choices":[null]}', 'data: {"choices":[{"delta":null}]}',
    'data: {"choices":[{"delta":{"content":null,"tool_calls":null}}]}',
    'data: {"choices":[{"delta":{"tool_calls":[null,{"index":0,"function":null}]}}]}',
    'data: {"usage":null}', 'data: {"usage":{"prompt_tokens":null}}', 'data: 123', 'data: "x"',
    'data: {"choices":[{"delta":{"content":"ok"},"finish_reason":"stop"}]}' })
check("nulls in a stream raise no Lua error", ok, res)
check("nulls in a stream: a tool call with no id or name is an error", ok and res[#res].event == "error")

local answer, err = claude.response_from_openai(cjson.encode({
    id = "x", choices = { { index = 0, finish_reason = "tool_calls", message = {
        role = "assistant", content = cjson.null, tool_calls = { {
            id = "call_1", type = "function",
            ["function"] = { name = "f", arguments = '{"n":123456789012345678,"a":[],"o":{},"f":0.30000000000000004}' } } } } } },
    usage = cjson.null }), "m")
check("a null content and usage raise no error", answer ~= nil, err)
check("tool arguments keep their text", answer and answer:find(
      '"input":{"n":123456789012345678,"a":[],"o":{},"f":0.30000000000000004}', 1, true), answer)
local doc = answer and cjson.decode(answer)
check("the answer is valid JSON with tool_use", doc and doc.content[1].type == "tool_use"
      and doc.stop_reason == "tool_use")

answer, err = claude.response_from_openai(cjson.encode({ choices = { { finish_reason = "length",
    message = { tool_calls = { { id = "c", ["function"] = { name = "delete_tree",
        arguments = '{"path":"/tmp/x","recursive":tr' } } } } } } }), "m")
check("arguments that do not parse are an error, not {}", answer == nil and err:find("not a JSON object")
      and err:find("max_tokens"), err)
answer, err = claude.response_from_openai(cjson.encode({ choices = { { finish_reason = "tool_calls",
    message = { tool_calls = { { id = "c", ["function"] = { name = "f", arguments = "[1]" } } } } } } }), "m")
check("arguments that are an array are an error", answer == nil, answer)
answer = claude.response_from_openai(cjson.encode({ choices = { { finish_reason = "tool_calls",
    message = { tool_calls = { { id = "c", ["function"] = { name = "f", arguments = "" } } } } } } }), "m")
check("empty arguments are {}", answer and answer:find('"input":{}', 1, true), answer)
answer = claude.response_from_openai(cjson.encode({ choices = { { finish_reason = "tool_calls",
    message = { tool_calls = { { id = "c", ["function"] = { name = "f", arguments = "NaN" } } } } } } }), "m")
check("NaN is not a JSON object", answer == nil)
answer = claude.response_from_openai(cjson.encode({ choices = { { finish_reason = "content_filter",
    message = { content = "x" } } } }), "m")
check("content_filter is refusal (complete answer)", answer and cjson.decode(answer).stop_reason == "refusal")
answer = claude.response_from_openai(cjson.encode({ choices = { { finish_reason = "stop",
    message = { content = "<think>why</think>because" } } } }), "m")
doc = answer and cjson.decode(answer)
check("thinking then text", doc and doc.content[1].type == "thinking" and doc.content[1].thinking == "why"
      and doc.content[2].text == "because")

-- ---------------------------------------------------------------- <think> in one delta (buffered mode)

ev = run(claude, { chunk({ content = "<think>hidden reasoning</think>the answer" }), chunk({}, "stop") })
local blocks = {}
for _, e in ipairs(ev) do
    if e.event == "content_block_start" then blocks[#blocks + 1] = { type = e.data.content_block.type, text = "" } end
    if e.event == "content_block_delta" then
        local b = blocks[#blocks]
        b.text = b.text .. (e.data.delta.text or e.data.delta.thinking or "")
    end
end
check("one delta with <think>: thinking then text", #blocks == 2 and blocks[1].type == "thinking"
      and blocks[1].text == "hidden reasoning" and blocks[2].type == "text" and blocks[2].text == "the answer")

-- Tags split across deltas.
local splitter = think.new()
local pieces = {}
for _, part in ipairs({ "<th", "ink>a", "b</th", "ink", ">c" }) do
    for _, p in ipairs(splitter:feed(part)) do pieces[#pieces + 1] = p[1] .. (p[2] and ("=" .. p[2]) or "") end
end
for _, p in ipairs(splitter:finish()) do pieces[#pieces + 1] = p[1] .. "=" .. p[2] end
check("split tags", table.concat(pieces, " ") == "thinking_start thinking=a thinking=b thinking_end text=c",
      table.concat(pieces, " "))
splitter = think.new()
pieces = {}
for _, p in ipairs(splitter:feed("<thi")) do pieces[#pieces + 1] = p[1] end
for _, p in ipairs(splitter:finish()) do pieces[#pieces + 1] = p[1] .. "=" .. p[2] end
check("a partial open tag at the end is text", table.concat(pieces, " ") == "text=<thi")
local r, a = think.split("<think>never closed")
check("an unclosed think is all reasoning", r == "never closed" and a == "")
r, a = think.split("plain <think>x</think>")
check("only a leading <think> opens reasoning", r == nil and a == "plain <think>x</think>")

-- ---------------------------------------------------------------- linear time

local spaces = string.rep(" ", 80000)
local started = ngx.now()
ngx.update_time()
started = ngx.now()
local state = claude.new_stream_state("m")
claude.stream_chunk_from_openai(state, "data: " .. spaces .. '{"choices":[{"index":0,"delta":{"content":"echo:'
    .. spaces .. '"},"finish_reason":"stop"}]}' .. spaces)
local rstate = responses.new_stream_state("m")
responses.stream_chunk_from_openai(rstate, "data: " .. spaces .. '{"choices":[{"index":0,"delta":{"content":"echo:'
    .. spaces .. '"},"finish_reason":"stop"}]}' .. spaces)
ngx.update_time()
check("80,000 spaces take linear time", ngx.now() - started < 0.5, ngx.now() - started)

-- ---------------------------------------------------------------- state cap

state = claude.new_stream_state("m")
claude.stream_chunk_from_openai(state, chunk(call_start(0, "c", "big")))
local mib = string.rep("a", 1024 * 1024)
for _ = 1, 17 do claude.stream_chunk_from_openai(state, chunk(call_args(0, mib))) end
check("tool arguments beyond the cap fail the stream", state.error and state.error.message:find("larger than"))

-- ---------------------------------------------------------------- Messages: requests

local function req(body)
    return claude.request_to_openai(body)
end
local o = req({ model = "m", messages = {}, tool_choice = { type = "none" } })
check("tool_choice none", o.tool_choice == "none")
o = req({ model = "m", messages = {}, tool_choice = { type = "any", disable_parallel_tool_use = true } })
check("tool_choice any, no parallel calls", o.tool_choice == "required" and o.parallel_tool_calls == false)
o = req({ model = "m", messages = {}, tool_choice = { type = "auto" } })
check("tool_choice auto", o.tool_choice == "auto" and o.parallel_tool_calls == nil)
o = req({ model = "m", messages = {}, tool_choice = { type = "tool", name = "ls" } })
check("tool_choice tool", o.tool_choice.type == "function" and o.tool_choice["function"].name == "ls")
local none, message = req({ model = "m", messages = {}, tool_choice = { type = "something_new" } })
check("an unknown tool_choice is refused", none == nil and message:find("not supported"), message)
none, message = req({ model = "m", messages = {}, tool_choice = { type = "tool" } })
check("tool_choice tool without a name is refused", none == nil, message)
ok, res = pcall(req, { model = "m", messages = { cjson.null, 3 }, system = cjson.null })
check("a message that is not an object is refused, without a Lua error", ok and res == nil)
ok, res = pcall(req, { model = "m", messages = cjson.null, tools = cjson.null, tool_choice = cjson.null,
                       max_tokens = cjson.null, stop_sequences = cjson.null })
check("null fields are absent", ok and res and res.max_tokens == nil and res.tools == nil, res)

-- ---------------------------------------------------------------- Responses

ev = run(responses, two_calls)
local added, done, outputs = {}, {}, {}
for _, e in ipairs(ev) do
    if e.event == "response.output_item.added" then added[#added + 1] = e.data.output_index .. ":" .. e.data.item.type end
    if e.event == "response.output_item.done" then done[#done + 1] = e.data.output_index end
end
check("responses: one output_index per item", table.concat(added, " ") ==
      "0:message 1:function_call 2:function_call", table.concat(added, " "))
check("responses: items done in order", table.concat(done, ",") == "0,1,2")
local final = ev[#ev]
check("responses: completed with every item", final.event == "response.completed"
      and #final.data.response.output == 3 and final.data.response.output[3].arguments == '{"path":"b"}')

ev = run(responses, { chunk({ content = "cut" }), chunk({}, "length") })
check("responses: length is response.incomplete", ev[#ev].event == "response.incomplete"
      and ev[#ev].data.response.incomplete_details.reason == "max_output_tokens")
ev = run(responses, { chunk({ content = "x" }), chunk({}, "content_filter") })
check("responses: content_filter is incomplete", ev[#ev].event == "response.incomplete"
      and ev[#ev].data.response.incomplete_details.reason == "content_filter")
ev = run(responses, { chunk({ content = "no finish" }) })
check("responses: no finish_reason is an error", ev[#ev].event == "error"
      and not names(ev):find("response.completed"))
ev = run(responses, { chunk(call_start(0, "c", "t")), chunk(call_args(0, '{"a":')), chunk({}, "length") })
check("responses: a cut call is an error, never done", ev[#ev].event == "error"
      and not names(ev):find("function_call_arguments.done"), names(ev))
ev = run(responses, { "data: " .. cjson.encode({ error = { message = "boom" } }) })
check("responses: an error object is an error event", ev[#ev].event == "error" and ev[#ev].data.message:find("boom"))
ev = run(responses, { chunk({ content = "<think>r</think>a" }), chunk({}, "stop") })
check("responses: reasoning then message", ev[#ev].data.response.output[1].type == "reasoning"
      and ev[#ev].data.response.output[1].text == "r" and ev[#ev].data.response.output[2].content[1].text == "a")

local rdoc
rdoc, err = responses.response_from_openai(cjson.encode({ choices = { { finish_reason = "tool_calls",
    message = { content = cjson.null, tool_calls = { { id = "c", ["function"] = { name = "f",
        arguments = '{"n":123456789012345678,"a":[]}' } } } } } } }), "m")
check("responses: arguments keep their text", rdoc and rdoc.output[2].arguments == '{"n":123456789012345678,"a":[]}', err)
rdoc = responses.response_from_openai(cjson.encode({ choices = { { finish_reason = "content_filter",
    message = { content = "x" } } } }), "m")
check("responses: content_filter incomplete (complete answer)", rdoc.status == "incomplete"
      and rdoc.incomplete_details.reason == "content_filter")
rdoc, err = responses.response_from_openai(cjson.encode({ choices = { { finish_reason = "length",
    message = { tool_calls = { { id = "c", ["function"] = { name = "f", arguments = '{"a":' } } } } } } }), "m")
check("responses: arguments that do not parse are an error", rdoc == nil and err:find("not a JSON object"))

o = responses.request_to_openai({ model = "m", input = {
    { role = "developer", content = "be brief" },
    { role = "user", content = { { type = "input_text", text = "hi" } } },
    { type = "message", role = "assistant", content = "hello" } } })
check("responses: short-form items are messages", o and #o.messages == 3 and o.messages[1].role == "developer"
      and o.messages[1].content == "be brief" and o.messages[2].content == "hi")
none, message = responses.request_to_openai({ model = "m", input = { { type = "web_search_call", id = "x" } } })
check("responses: an unknown item type is refused", none == nil and message:find("web_search_call"))
none, message = responses.request_to_openai({ model = "m", input = { 3 } })
check("responses: an item that is not an object is refused", none == nil)
o = responses.request_to_openai({ model = "m", input = "x", tool_choice = { type = "function", name = "ls" } })
check("responses: tool_choice function", o.tool_choice.type == "function" and o.tool_choice["function"].name == "ls")
o = responses.request_to_openai({ model = "m", input = "x", tool_choice = "none" })
check("responses: tool_choice none", o.tool_choice == "none")
none, message = responses.request_to_openai({ model = "m", input = "x", tool_choice = { type = "file_search" } })
check("responses: an unknown tool_choice is refused", none == nil and message:find("not supported"))

-- ---------------------------------------------------------------- endings and argument text

for _, module in ipairs({ claude, responses }) do
    ev = run(module, { chunk({ content = "x" }), chunk({}, "abort") })
    check("an abort finish_reason is an error event", ev[#ev].event == "error", names(ev))
end
answer, err = claude.response_from_openai(cjson.encode({ choices = { { finish_reason = "error",
    message = { content = "x" } } } }), "m")
check("an error finish_reason is not a complete answer", answer == nil and err:find("'error'"), err)
rdoc, err = responses.response_from_openai(cjson.encode({ choices = { { finish_reason = "abort",
    message = { content = "x" } } } }), "m")
check("responses: an abort finish_reason is not a complete answer", rdoc == nil, err)
answer = claude.response_from_openai(cjson.encode({ choices = { { message = { content = "x" } } } }), "m")
check("a complete answer without a finish_reason ended normally",
      answer and cjson.decode(answer).stop_reason == "end_turn")

-- Arguments sent as an object (buffered mode passes the instance's own).
ev = run(claude, { chunk({ tool_calls = { { index = 0, id = "c", type = "function",
    ["function"] = { name = "w", arguments = { path = "/x" } } } } }), chunk({}, "tool_calls") })
local json_text = ""
for _, e in ipairs(ev) do
    if e.event == "content_block_delta" then json_text = json_text .. e.data.delta.partial_json end
end
check("object arguments are sent as their JSON", json_text == '{"path":"/x"}' and ev[#ev].event == "message_stop",
      json_text)

-- Text that only a lenient parser reads.
local raw_newline = '{"cmd":"a\nb"}'
raw_newline = raw_newline:gsub("\\n", "\n")  -- a raw newline inside the string
ev = run(claude, { chunk(call_start(0, "c", "sh")), chunk(call_args(0, raw_newline)), chunk({}, "tool_calls") })
check("stream: a raw control character in arguments is an error", ev[#ev].event == "error"
      and not names(ev):find("content_block_stop"), names(ev))
for _, bad in ipairs({ raw_newline, '{"n":1.}', '{"n":0x10}', '{"n":NaN}', '{"s":"\255"}' }) do
    answer, err = claude.response_from_openai(cjson.encode({ choices = { { finish_reason = "tool_calls",
        message = { tool_calls = { { id = "c", ["function"] = { name = "sh", arguments = bad } } } } } } }), "m")
    check("complete answer: arguments that are not strict JSON are an error: " .. bad:gsub("%c", "?"),
          answer == nil and err:find("not a JSON object"), answer)
    rdoc = responses.response_from_openai(cjson.encode({ choices = { { finish_reason = "tool_calls",
        message = { tool_calls = { { id = "c", ["function"] = { name = "sh", arguments = bad } } } } } } }), "m")
    check("responses: arguments that are not strict JSON are an error", rdoc == nil)
end

-- Blank arguments: no delta, so the client's input stays {}.
for _, module in ipairs({ claude, responses }) do
    ev = run(module, { chunk(call_start(0, "c", "now")), chunk(call_args(0, "  ")), chunk({}, "tool_calls") })
    local deltas = 0
    for _, e in ipairs(ev) do
        if e.event == "content_block_delta" or e.event == "response.function_call_arguments.delta" then
            deltas = deltas + 1
        end
    end
    check("blank arguments send no delta", deltas == 0 and ev[#ev].event ~= "error", names(ev))
end

-- ---------------------------------------------------------------- unmappable requests

none, message = req({ model = "m", messages = { { role = "user", content = {
    { type = "document", source = { type = "base64", data = "x" } } } } } })
check("a document block is refused", none == nil and message:find("document"), message)
o = req({ model = "m", messages = { { role = "assistant", content = {
    { type = "redacted_thinking", data = "x" }, { type = "text", text = "hi" } } } } })
check("redacted thinking is left out", o and o.messages[1].content == "hi")
none, message = req({ model = "m", messages = { { role = "assistant", content = {
    { type = "server_tool_use", id = "x" } } } } })
check("an unknown assistant block is refused", none == nil, message)
o = req({ model = "m", messages = { { role = "user", content = {
    { type = "tool_result", tool_use_id = "t1", content = {
        { type = "text", text = "the screenshot" },
        { type = "image", source = { type = "base64", media_type = "image/png", data = "AAAA" } } } },
    { type = "tool_result", tool_use_id = "t2", content = "done" } } } } })
check("tool results: text in tool messages, their images in the user message after them",
      o and #o.messages == 3 and o.messages[1].role == "tool" and o.messages[1].content == "the screenshot"
      and o.messages[2].role == "tool" and o.messages[3].role == "user"
      and o.messages[3].content[1].type == "image_url"
      and o.messages[3].content[1].image_url.url == "data:image/png;base64,AAAA")
none, message = req({ model = "m", messages = { { role = "user", content = {
    { type = "tool_result", tool_use_id = "t1", content = { { type = "document" } } } } } } })
check("tool results: an unknown part is refused", none == nil and message:find("document"), message)
o = req({ model = "m", messages = {}, max_tokens = 1 / 0, temperature = 0 / 0 })
check("non-finite numbers are left out", o and o.max_tokens == nil and o.temperature == nil)

none, message = responses.request_to_openai({ model = "m", input = "x", previous_response_id = "resp_1" })
check("responses: previous_response_id is refused", none == nil and message:find("previous_response_id"))
o = responses.request_to_openai({ model = "m", input = "x", reasoning = { effort = "high" },
    text = { format = { type = "json_schema", name = "s", schema = { type = "object" }, strict = true } } })
check("responses: reasoning.effort and text.format are mapped", o.reasoning_effort == "high"
      and o.response_format.type == "json_schema" and o.response_format.json_schema.name == "s"
      and o.response_format.json_schema.strict == true)
o = responses.request_to_openai({ model = "m", input = { { role = "user", content = {
    { type = "input_text", text = "what is this" },
    { type = "input_image", image_url = "data:image/png;base64,AAAA", detail = "low" } } } } })
check("responses: an image becomes an image_url part", o and type(o.messages[1].content) == "table"
      and o.messages[1].content[2].type == "image_url"
      and o.messages[1].content[2].image_url.url == "data:image/png;base64,AAAA")
o = responses.request_to_openai({ model = "m", input = {
    { type = "function_call", call_id = "c1", name = "ls", arguments = "{}" },
    { type = "function_call_output", call_id = "c1", output = {
        { type = "input_text", text = "a" }, { type = "input_text", text = "b" } } } } })
check("responses: function_call_output parts become the tool's text",
      o and o.messages[2].role == "tool" and o.messages[2].content == "a\nb")
none, message = responses.request_to_openai({ model = "m", input = {
    { type = "function_call_output", call_id = "c1", output = { { type = "input_image", image_url = "x" } } } } })
check("responses: a function_call_output image is refused", none == nil and message:find("input_image"), message)
none, message = responses.request_to_openai({ model = "m", input = { { role = "user", content = {
    { type = "input_file", file_id = "f" } } } } })
check("responses: an input_file part is refused", none == nil and message:find("input_file"), message)

print(string.format("%d passed, %d failed", passes, failures))
if failures > 0 then os.exit(1) end
