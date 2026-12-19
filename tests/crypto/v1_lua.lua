-- Drives lua/e2ee_crypto.lua for tests/crypto/test_crypto.py (run under `resty`).
--
--   resty -I lua tests/crypto/v1_lua.lua vectors <vectors.json>
--   resty -I lua tests/crypto/v1_lua.lua request <pubkey b64> <payload file> <out json>
--   resty -I lua tests/crypto/v1_lua.lua response <response_sk hex file> <blob file> <out file>
--
-- E2EE_NATIVE_LIB names the library.

local cjson = require("cjson.safe")
local crypto = require("e2ee_crypto")

local function read(path)
    local f = assert(io.open(path, "rb"))
    local data = f:read("*a")
    f:close()
    return data
end

local function write(path, data)
    local f = assert(io.open(path, "wb"))
    f:write(data)
    f:close()
end

local function unhex(s)
    return (s:gsub("..", function(pair) return string.char(tonumber(pair, 16)) end))
end

local function hex(s)
    return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end

assert(crypto.init())
local mode = arg[1]

if mode == "vectors" then
    local v = cjson.decode(read(arg[2]))
    local failures = 0
    local function check(name, cond)
        if not cond then
            failures = failures + 1
            print("FAIL " .. name)
        end
    end

    for i, case in ipairs(v.mlkem768) do
        local ss = crypto.mlkem_decapsulate(unhex(case.dk), unhex(case.ct))
        check("mlkem decapsulate " .. i, ss == unhex(case.ss))
    end
    for _, case in ipairs(v.chacha20poly1305) do
        local sealed = unhex(case.nonce) .. unhex(case.ct) .. unhex(case.tag)
        check("aead open " .. case.name,
              crypto.open(unhex(case.key), sealed, unhex(case.aad)) == unhex(case.pt))
        local bad = sealed:sub(1, -2) .. string.char((sealed:byte(-1) + 1) % 256)
        check("aead refuses a changed tag " .. case.name,
              crypto.open(unhex(case.key), bad, unhex(case.aad)) == nil)
        local again = crypto.seal(unhex(case.key), unhex(case.pt), unhex(case.aad))
        check("aead seal/open " .. case.name,
              crypto.open(unhex(case.key), again, unhex(case.aad)) == unhex(case.pt))
    end

    local v1 = v.v1
    local sk = unhex(v1.response_sk)
    local blob = unhex(v1.response_blob)
    check("v1 response", crypto.decrypt_response(blob, sk) == v1.response_plaintext)
    local flipped = blob:sub(1, 1200) .. string.char((blob:byte(1201) + 1) % 256) .. blob:sub(1202)
    check("v1 response refuses a changed byte", crypto.decrypt_response(flipped, sk) == nil)
    check("v1 response refuses a short blob", crypto.decrypt_response(blob:sub(1, 1115), sk) == nil)
    local other_pk, other_sk = crypto.mlkem_keygen()
    check("v1 response refuses another key",
          other_pk and crypto.decrypt_response(blob, other_sk) == nil)

    local key = crypto.decrypt_stream_init(sk, v1.stream_init)
    check("v1 stream key", key == unhex(v1.stream_key))
    for i, chunk in ipairs(v1.stream_chunks) do
        check("v1 stream chunk " .. i, crypto.decrypt_stream_chunk(chunk, key) == v1.stream_plaintexts[i])
    end
    check("v1 stream chunk under another key",
          crypto.decrypt_stream_chunk(v1.stream_chunks[1], other_sk:sub(1, 32)) == nil)

    -- gzip bounds
    local packed = crypto.gzip(string.rep("x", 300000))
    check("gzip round trip of a large answer", crypto.gunzip(packed) == string.rep("x", 300000))
    check("gunzip refuses trailing bytes", crypto.gunzip(packed .. "\0") == nil)

    -- request bodies keep their bytes
    local pk = ngx.decode_base64(v1.instance_pk)
    local _, rsk, err = crypto.build_e2ee_request(v1.instance_pk, "[1,2]")
    check("a JSON array body is refused", rsk == nil and err ~= nil)
    _, rsk = crypto.build_e2ee_request(v1.instance_pk, '{"e2e_response_pk":"x"}')
    check("a body that already carries e2e_response_pk is refused", rsk == nil)
    check("instance key decodes", pk and #pk == 1184)
    _, rsk = crypto.build_e2ee_request(v1.instance_pk, '{"model":"a"}\0{"x":{}}')
    check("a body with a NUL byte is refused", rsk == nil)
    -- Long runs of spaces (in a string and after the object) cost linear time.
    local spaced = '{"content":"' .. string.rep(" ", 1024 * 1024) .. '"}' .. string.rep(" ", 200000)
    ngx.update_time()
    local started = ngx.now()
    local spaced_blob = crypto.build_e2ee_request(v1.instance_pk, spaced)
    ngx.update_time()
    check("1 MiB of spaces is sealed in linear time", spaced_blob and ngx.now() - started < 20)
    check("open refuses a short key", crypto.open("short", string.rep("x", 40)) == nil)
    check("seal refuses a short key", crypto.seal("short", "x") == nil)
    check("derive_key refuses a short salt source", crypto.derive_key(string.rep("k", 32), "x", "i") == nil)

    print(failures == 0 and "ok" or (failures .. " failed"))
    os.exit(failures == 0 and 0 or 1)

elseif mode == "request" then
    local blob, response_sk, err = crypto.build_e2ee_request(arg[2], read(arg[3]))
    assert(blob, err)
    write(arg[4], cjson.encode({ blob = ngx.encode_base64(blob), response_sk = hex(response_sk) }))

elseif mode == "response" then
    local plaintext, err = crypto.decrypt_response(read(arg[3]), unhex(read(arg[2])))
    assert(plaintext, err)
    write(arg[4], plaintext)

else
    error("unknown mode " .. tostring(mode))
end
