--
-- e2ee_crypto.lua - the E2EE envelope, through FFI bindings to libe2ee.so
--
-- E2E v1, byte-compatible with the instance side:
--
--   blob = mlkem_ct (1088) || nonce (12) || ciphertext || tag (16)
--
--   request:  ML-KEM-768 encapsulation to the instance's key; key =
--             HKDF-SHA256(shared secret, salt = mlkem_ct[:16], info =
--             "e2e-req-v1"); ChaCha20-Poly1305 over gzip(the JSON body with
--             "e2e_response_pk", the base64 of a fresh ML-KEM-768 public key
--             made for this request, added as its last member).
--   response: the same shape, encapsulated to that response key, info
--             "e2e-resp-v1", gzip inside.
--   stream:   e2e_init carries an ML-KEM ciphertext to the response key
--             (info "e2e-stream-v1"); each chunk is nonce || ciphertext || tag
--             under the derived stream key.
--
-- v1 uses no additional authenticated data; seal/open take one for later
-- protocol versions.
--
-- The library is /usr/local/openresty/lib/libe2ee.so, or E2EE_NATIVE_LIB.
--

local ffi = require("ffi")
local cjson = require("cjson.safe").new()
cjson.decode_array_with_array_mt(true)

ffi.cdef[[
    int e2ee_abi_version(void);
    int e2ee_init(void);

    int e2ee_mlkem_keygen(uint8_t *pk, uint8_t *sk);
    int e2ee_mlkem_encapsulate(const uint8_t *pk, uint8_t *ct, uint8_t *ss);
    int e2ee_mlkem_decapsulate(const uint8_t *sk, const uint8_t *ct, uint8_t *ss);

    int e2ee_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                         const uint8_t *salt, size_t salt_len,
                         const uint8_t *info, size_t info_len,
                         uint8_t *okm, size_t okm_len);

    int e2ee_chacha20poly1305_seal(const uint8_t *key, const uint8_t *nonce,
                                   const uint8_t *aad, size_t aad_len,
                                   const uint8_t *pt, size_t pt_len,
                                   uint8_t *ct, uint8_t *tag);
    int e2ee_chacha20poly1305_open(const uint8_t *key, const uint8_t *nonce,
                                   const uint8_t *aad, size_t aad_len,
                                   const uint8_t *ct, size_t ct_len,
                                   const uint8_t *tag, uint8_t *pt);

    int e2ee_sha256(const uint8_t *in, size_t in_len, uint8_t *out);

    long e2ee_gzip_compress(const uint8_t *in, size_t in_len,
                            uint8_t *out, size_t out_max);
    long e2ee_gzip_decompress(const uint8_t *in, size_t in_len,
                              uint8_t *out, size_t out_max);

    int e2ee_random_bytes(uint8_t *out, size_t len);
]]

local LIB_PATH = os.getenv("E2EE_NATIVE_LIB") or "/usr/local/openresty/lib/libe2ee.so"
local lib = ffi.load(LIB_PATH)

local _M = {}

local ABI_VERSION = 2
-- A library with other declarations must never be called through these.
if lib.e2ee_abi_version() ~= ABI_VERSION then
    error(LIB_PATH .. " implements ABI " .. tostring(lib.e2ee_abi_version())
          .. ", this module needs " .. ABI_VERSION)
end
local MLKEM_PK_SIZE = 1184
local MLKEM_SK_SIZE = 2400
local MLKEM_CT_SIZE = 1088
local MLKEM_SS_SIZE = 32
local KEY_SIZE = 32
local NONCE_SIZE = 12
local TAG_SIZE = 16
local MIN_BLOB = MLKEM_CT_SIZE + NONCE_SIZE + TAG_SIZE
local ERR_SPACE = -3

-- The largest decompressed answer accepted (a gzip bomb stops here).
local MAX_PLAINTEXT = 64 * 1024 * 1024

local INFO_REQ = "e2e-req-v1"
local INFO_RESP = "e2e-resp-v1"
local INFO_STREAM = "e2e-stream-v1"
local RESPONSE_PK_FIELD = "e2e_response_pk"

_M.MLKEM_PK_SIZE = MLKEM_PK_SIZE
_M.MLKEM_SK_SIZE = MLKEM_SK_SIZE
_M.MLKEM_CT_SIZE = MLKEM_CT_SIZE

local function u8(s)
    return ffi.cast("const uint8_t *", s)
end

--- Initialize the library. Call once per worker.
function _M.init()
    if lib.e2ee_init() ~= 0 then
        return nil, "e2ee_init failed (no random source)"
    end
    return true
end

--- Cryptographically secure random bytes.
function _M.random_bytes(n)
    local buf = ffi.new("uint8_t[?]", n)
    if lib.e2ee_random_bytes(buf, n) ~= 0 then
        error("random source failed")
    end
    return ffi.string(buf, n)
end

--- SHA-256 of a string (32 raw bytes).
function _M.sha256(data)
    local out = ffi.new("uint8_t[32]")
    if lib.e2ee_sha256(u8(data), #data, out) ~= 0 then
        return nil, "sha256 failed"
    end
    return ffi.string(out, 32)
end

--- A fresh ML-KEM-768 key pair: public key, secret key (raw bytes).
function _M.mlkem_keygen()
    local pk = ffi.new("uint8_t[?]", MLKEM_PK_SIZE)
    local sk = ffi.new("uint8_t[?]", MLKEM_SK_SIZE)
    if lib.e2ee_mlkem_keygen(pk, sk) ~= 0 then
        return nil, nil, "ML-KEM keygen failed"
    end
    return ffi.string(pk, MLKEM_PK_SIZE), ffi.string(sk, MLKEM_SK_SIZE)
end

--- Encapsulate to a raw public key: ciphertext, shared secret.
function _M.mlkem_encapsulate(pk)
    if type(pk) ~= "string" or #pk ~= MLKEM_PK_SIZE then
        return nil, nil, "invalid ML-KEM public key"
    end
    local ct = ffi.new("uint8_t[?]", MLKEM_CT_SIZE)
    local ss = ffi.new("uint8_t[?]", MLKEM_SS_SIZE)
    if lib.e2ee_mlkem_encapsulate(u8(pk), ct, ss) ~= 0 then
        return nil, nil, "ML-KEM encapsulation refused the public key"
    end
    return ffi.string(ct, MLKEM_CT_SIZE), ffi.string(ss, MLKEM_SS_SIZE)
end

--- Decapsulate a ciphertext with a raw secret key: shared secret.
function _M.mlkem_decapsulate(sk, ct)
    if type(sk) ~= "string" or #sk ~= MLKEM_SK_SIZE
            or type(ct) ~= "string" or #ct ~= MLKEM_CT_SIZE then
        return nil, "invalid ML-KEM secret key or ciphertext"
    end
    local ss = ffi.new("uint8_t[?]", MLKEM_SS_SIZE)
    if lib.e2ee_mlkem_decapsulate(u8(sk), u8(ct), ss) ~= 0 then
        return nil, "ML-KEM decapsulation failed"
    end
    return ffi.string(ss, MLKEM_SS_SIZE)
end

--- HKDF-SHA256 with salt mlkem_ct[:16], 32 bytes.
local function derive_key(shared_secret, mlkem_ct, info)
    if type(shared_secret) ~= "string" or type(mlkem_ct) ~= "string" or #mlkem_ct < 16
            or type(info) ~= "string" then
        return nil, "invalid key derivation input"
    end
    local okm = ffi.new("uint8_t[?]", KEY_SIZE)
    if lib.e2ee_hkdf_sha256(u8(shared_secret), #shared_secret, u8(mlkem_ct), 16,
                            u8(info), #info, okm, KEY_SIZE) ~= 0 then
        return nil, "HKDF derivation failed"
    end
    return ffi.string(okm, KEY_SIZE)
end
_M.derive_key = derive_key

--- ChaCha20-Poly1305 with a fresh random nonce: nonce || ciphertext || tag.
function _M.seal(key, plaintext, aad)
    aad = aad or ""
    if type(key) ~= "string" or #key ~= KEY_SIZE or type(plaintext) ~= "string"
            or type(aad) ~= "string" then
        return nil, "invalid seal input"
    end
    local nonce = _M.random_bytes(NONCE_SIZE)
    local n = #plaintext
    local ct = ffi.new("uint8_t[?]", n > 0 and n or 1)
    local tag = ffi.new("uint8_t[?]", TAG_SIZE)
    if lib.e2ee_chacha20poly1305_seal(u8(key), u8(nonce), u8(aad), #aad,
                                      u8(plaintext), n, ct, tag) ~= 0 then
        return nil, "encryption failed"
    end
    return nonce .. ffi.string(ct, n) .. ffi.string(tag, TAG_SIZE)
end

--- Opens nonce || ciphertext || tag: the plaintext, or nil and an error.
function _M.open(key, sealed, aad)
    aad = aad or ""
    if type(key) ~= "string" or #key ~= KEY_SIZE or type(aad) ~= "string" then
        return nil, "invalid key"
    end
    if type(sealed) ~= "string" or #sealed < NONCE_SIZE + TAG_SIZE then
        return nil, "sealed data too short"
    end
    local n = #sealed - NONCE_SIZE - TAG_SIZE
    local base = u8(sealed)
    local pt = ffi.new("uint8_t[?]", n > 0 and n or 1)
    if lib.e2ee_chacha20poly1305_open(u8(key), base, u8(aad), #aad,
                                      base + NONCE_SIZE, n, base + NONCE_SIZE + n,
                                      pt) ~= 0 then
        return nil, "authentication failed"
    end
    return ffi.string(pt, n)
end

--- gzip (no timestamp).
function _M.gzip(data)
    local cap = #data + math.floor(#data / 8) + 1024
    for _ = 1, 4 do
        local out = ffi.new("uint8_t[?]", cap)
        local n = tonumber(lib.e2ee_gzip_compress(u8(data), #data, out, cap))
        if n >= 0 then
            return ffi.string(out, n)
        end
        if n ~= ERR_SPACE then
            break
        end
        cap = cap * 2
    end
    return nil, "gzip compression failed"
end

--- gunzip of exactly one member, at most MAX_PLAINTEXT bytes.
function _M.gunzip(data)
    local cap = math.min(math.max(#data * 4, 65536), MAX_PLAINTEXT)
    while true do
        local out = ffi.new("uint8_t[?]", cap)
        local n = tonumber(lib.e2ee_gzip_decompress(u8(data), #data, out, cap))
        if n >= 0 then
            return ffi.string(out, n)
        end
        if n ~= ERR_SPACE then
            return nil, "gzip decompression failed"
        end
        if cap >= MAX_PLAINTEXT then
            return nil, "decompressed answer larger than " .. MAX_PLAINTEXT .. " bytes"
        end
        cap = math.min(cap * 4, MAX_PLAINTEXT)
    end
end

--- payload_json with "e2e_response_pk" added as the last member of its top-level
-- object; the other bytes are kept as they are.
local function with_response_pk(payload_json, response_pk_b64)
    -- The JSON decoder stops at a NUL byte; the instance's parser does not.
    if type(payload_json) ~= "string" or payload_json:find("\0", 1, true) then
        return nil, "request body is not a JSON object"
    end
    local value = cjson.decode(payload_json)
    if type(value) ~= "table" or getmetatable(value) == cjson.array_mt then
        return nil, "request body is not a JSON object"
    end
    if value[RESPONSE_PK_FIELD] ~= nil then
        return nil, "request body already carries " .. RESPONSE_PK_FIELD
    end
    -- The closing brace: the last byte that is not JSON whitespace (a byte scan;
    -- a pattern anchored only at the end would be quadratic in long runs of spaces).
    local last = #payload_json
    while last > 0 do
        local b = payload_json:byte(last)
        if b ~= 32 and b ~= 9 and b ~= 10 and b ~= 13 then
            break
        end
        last = last - 1
    end
    if last == 0 or payload_json:byte(last) ~= 125 then  -- "}"
        return nil, "request body does not end its object"
    end
    local separator = next(value) == nil and "" or ","
    return payload_json:sub(1, last - 1) .. separator .. '"' .. RESPONSE_PK_FIELD .. '":"'
        .. response_pk_b64 .. '"}'
end

--- Build an encrypted E2EE v1 request blob.
-- @param e2e_pubkey_b64  base64 ML-KEM-768 public key of the instance
-- @param payload_json    JSON object text of the request
-- @return blob, response_sk (raw); or nil, nil, error, kind ("key": the
--         instance key is unusable, "body": the request body, else nil)
function _M.build_e2ee_request(e2e_pubkey_b64, payload_json)
    local e2e_pubkey = type(e2e_pubkey_b64) == "string" and ngx.decode_base64(e2e_pubkey_b64)
    if not e2e_pubkey or #e2e_pubkey ~= MLKEM_PK_SIZE then
        return nil, nil, "invalid server pubkey", "key"
    end

    local response_pk, response_sk, err = _M.mlkem_keygen()
    if not response_pk then
        return nil, nil, err
    end

    local augmented
    augmented, err = with_response_pk(payload_json, ngx.encode_base64(response_pk))
    if not augmented then
        return nil, nil, err, "body"
    end

    local compressed
    compressed, err = _M.gzip(augmented)
    if not compressed then
        return nil, nil, err
    end

    local mlkem_ct, shared_secret
    mlkem_ct, shared_secret, err = _M.mlkem_encapsulate(e2e_pubkey)
    if not mlkem_ct then
        return nil, nil, err, "key"
    end

    local key
    key, err = derive_key(shared_secret, mlkem_ct, INFO_REQ)
    if not key then
        return nil, nil, err
    end

    local sealed
    sealed, err = _M.seal(key, compressed)
    if not sealed then
        return nil, nil, err
    end
    return mlkem_ct .. sealed, response_sk
end

--- Decrypt a non-streaming E2EE v1 answer: the decompressed bytes.
function _M.decrypt_response(response_blob, response_sk)
    if type(response_blob) ~= "string" or #response_blob < MIN_BLOB then
        return nil, "response too short"
    end
    local mlkem_ct = response_blob:sub(1, MLKEM_CT_SIZE)
    local ss, err = _M.mlkem_decapsulate(response_sk, mlkem_ct)
    if not ss then
        return nil, err
    end
    local key
    key, err = derive_key(ss, mlkem_ct, INFO_RESP)
    if not key then
        return nil, err
    end
    local compressed
    compressed, err = _M.open(key, response_blob:sub(MLKEM_CT_SIZE + 1))
    if not compressed then
        return nil, "decryption failed (" .. err .. ")"
    end
    return _M.gunzip(compressed)
end

--- The stream key from an e2e_init event's base64 ML-KEM ciphertext.
function _M.decrypt_stream_init(response_sk, mlkem_ct_b64)
    local mlkem_ct = type(mlkem_ct_b64) == "string" and ngx.decode_base64(mlkem_ct_b64)
    if not mlkem_ct or #mlkem_ct ~= MLKEM_CT_SIZE then
        return nil, "invalid e2e_init ciphertext"
    end
    local ss, err = _M.mlkem_decapsulate(response_sk, mlkem_ct)
    if not ss then
        return nil, "stream init decapsulation failed"
    end
    return derive_key(ss, mlkem_ct, INFO_STREAM)
end

--- Decrypt one base64 stream chunk (nonce || ciphertext || tag).
function _M.decrypt_stream_chunk(enc_chunk_b64, stream_key)
    local raw = type(enc_chunk_b64) == "string" and ngx.decode_base64(enc_chunk_b64)
    if not raw or #raw < NONCE_SIZE + TAG_SIZE then
        return nil, "invalid stream chunk"
    end
    local plaintext, err = _M.open(stream_key, raw)
    if not plaintext then
        return nil, "stream chunk decryption failed (" .. err .. ")"
    end
    return plaintext
end

return _M
