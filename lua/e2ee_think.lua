--
-- e2ee_think.lua - split a model's text into reasoning ("<think>...</think>")
-- and answer, as it streams
--
-- A reasoning model may start its text with "<think>"; everything up to the
-- matching "</think>" is reasoning, the rest is the answer. The text may arrive
-- in pieces of any size (one token, or the whole answer at once), and a tag may
-- be split across pieces. Only a "<think>" at the very start opens reasoning.
--
--   local splitter = think.new()
--   for _, piece in ipairs(splitter:feed(text)) do ... end   -- as the text arrives
--   for _, piece in ipairs(splitter:finish()) do ... end     -- at the end
--
-- Pieces, in order:
--   {"thinking_start"}          reasoning begins
--   {"thinking", text}          reasoning text
--   {"thinking_end"}            "</think>" was seen
--   {"text", text}              answer text
-- At most #"</think>" bytes are held back between pieces.
--

local _M = {}
local Splitter = {}
Splitter.__index = Splitter

local OPEN = "<think>"
local CLOSE = "</think>"

function _M.new()
    return setmetatable({ mode = "detect", held = "" }, Splitter)
end

-- The length of the longest proper prefix of tag that s ends with.
local function partial_tag(s, tag)
    for k = math.min(#s, #tag - 1), 1, -1 do
        if s:sub(-k) == tag:sub(1, k) then
            return k
        end
    end
    return 0
end

function Splitter:feed(text)
    local out = {}
    local s = self.held .. (text or "")
    self.held = ""
    while s ~= "" do
        if self.mode == "detect" then
            if #s < #OPEN and OPEN:sub(1, #s) == s then
                self.held = s  -- may still become "<think>"
                return out
            end
            if s:sub(1, #OPEN) == OPEN then
                self.mode = "thinking"
                out[#out + 1] = { "thinking_start" }
                s = s:sub(#OPEN + 1)
            else
                self.mode = "text"
            end
        elseif self.mode == "thinking" then
            local at = s:find(CLOSE, 1, true)
            if at then
                if at > 1 then
                    out[#out + 1] = { "thinking", s:sub(1, at - 1) }
                end
                out[#out + 1] = { "thinking_end" }
                self.mode = "text"
                s = s:sub(at + #CLOSE)
            else
                local keep = partial_tag(s, CLOSE)
                if keep < #s then
                    out[#out + 1] = { "thinking", s:sub(1, #s - keep) }
                end
                self.held = s:sub(#s - keep + 1)
                return out
            end
        else
            out[#out + 1] = { "text", s }
            return out
        end
    end
    return out
end

--- The end of the text: what was held back.
function Splitter:finish()
    local out = {}
    if self.held ~= "" then
        out[1] = { self.mode == "thinking" and "thinking" or "text", self.held }
        self.held = ""
    end
    return out
end

--- Whole text at once: the reasoning (or nil when there is none) and the answer.
function _M.split(text)
    local splitter = _M.new()
    local thinking, answer, seen = {}, {}, false
    local pieces = splitter:feed(text)
    for _, piece in ipairs(splitter:finish()) do
        pieces[#pieces + 1] = piece
    end
    for _, piece in ipairs(pieces) do
        if piece[1] == "thinking_start" then
            seen = true
        elseif piece[1] == "thinking" then
            thinking[#thinking + 1] = piece[2]
        elseif piece[1] == "text" then
            answer[#answer + 1] = piece[2]
        end
    end
    return seen and table.concat(thinking) or nil, table.concat(answer)
end

return _M
