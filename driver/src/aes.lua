-- AES-128 (ECB e GCM) e base64 em Lua puro. As mensagens da Gree têm poucas centenas de bytes.
local bits = require "bits"
local bxor, band, rshift = bits.bxor, bits.band, bits.rshift

local M = {}

local function xtime(a)
  a = a * 2
  if a > 255 then a = bxor(a - 256, 0x1b) end
  return a
end

local function gmul(a, b)
  local r = 0
  while b > 0 do
    if b % 2 == 1 then r = bxor(r, a) end
    a = xtime(a)
    b = rshift(b, 1)
  end
  return r
end

local SBOX, INV = {}, {}
do
  local function rotl8(x, n)
    for _ = 1, n do
      x = x * 2
      if x > 255 then x = x - 255 end
    end
    return x
  end
  local p, q = 1, 1
  repeat
    p = bxor(p, xtime(p)) -- p * 3
    q = gmul(q, 0xf6) -- q / 3
    local x = bxor(bxor(bxor(q, rotl8(q, 1)), bxor(rotl8(q, 2), rotl8(q, 3))), rotl8(q, 4))
    SBOX[p] = bxor(x, 0x63)
  until p == 1
  SBOX[0] = 0x63
  for i = 0, 255 do INV[SBOX[i]] = i end
end

local MUL = {}
for _, f in ipairs({ 2, 3, 9, 11, 13, 14 }) do
  MUL[f] = {}
  for i = 0, 255 do MUL[f][i] = gmul(i, f) end
end

local function expand(key)
  assert(#key == 16, "a chave deve ter 16 bytes")
  local w = { key:byte(1, 16) }
  local rcon = 1
  for i = 17, 176, 4 do
    local a, b, c, d = w[i - 4], w[i - 3], w[i - 2], w[i - 1]
    if (i - 1) % 16 == 0 then
      a, b, c, d = bxor(SBOX[b], rcon), SBOX[c], SBOX[d], SBOX[a]
      rcon = xtime(rcon)
    end
    w[i], w[i + 1] = bxor(w[i - 16], a), bxor(w[i - 15], b)
    w[i + 2], w[i + 3] = bxor(w[i - 14], c), bxor(w[i - 13], d)
  end
  return w
end

local function add_key(s, w, round)
  for i = 1, 16 do s[i] = bxor(s[i], w[round * 16 + i]) end
end

local function encrypt_block(w, block)
  local s = { block:byte(1, 16) }
  add_key(s, w, 0)
  for round = 1, 10 do
    local t = {}
    for i = 0, 15 do t[i + 1] = SBOX[s[(i + 4 * (i % 4)) % 16 + 1]] end
    if round < 10 then
      local m2, m3 = MUL[2], MUL[3]
      for c = 1, 13, 4 do
        local a, b, d, e = t[c], t[c + 1], t[c + 2], t[c + 3]
        t[c] = bxor(bxor(m2[a], m3[b]), bxor(d, e))
        t[c + 1] = bxor(bxor(a, m2[b]), bxor(m3[d], e))
        t[c + 2] = bxor(bxor(a, b), bxor(m2[d], m3[e]))
        t[c + 3] = bxor(bxor(m3[a], b), bxor(d, m2[e]))
      end
    end
    s = t
    add_key(s, w, round)
  end
  return string.char(table.unpack(s))
end

local function decrypt_block(w, block)
  local s = { block:byte(1, 16) }
  add_key(s, w, 10)
  for round = 9, 0, -1 do
    local t = {}
    for i = 0, 15 do t[(i + 4 * (i % 4)) % 16 + 1] = INV[s[i + 1]] end
    s = t
    add_key(s, w, round)
    if round > 0 then
      local m9, m11, m13, m14 = MUL[9], MUL[11], MUL[13], MUL[14]
      for c = 1, 13, 4 do
        local a, b, d, e = s[c], s[c + 1], s[c + 2], s[c + 3]
        s[c] = bxor(bxor(m14[a], m11[b]), bxor(m13[d], m9[e]))
        s[c + 1] = bxor(bxor(m9[a], m14[b]), bxor(m11[d], m13[e]))
        s[c + 2] = bxor(bxor(m13[a], m9[b]), bxor(m14[d], m11[e]))
        s[c + 3] = bxor(bxor(m11[a], m13[b]), bxor(m9[d], m14[e]))
      end
    end
  end
  return string.char(table.unpack(s))
end

function M.ecb_encrypt(key, data)
  local w, out = expand(key), {}
  local pad = 16 - #data % 16
  data = data .. string.char(pad):rep(pad)
  for i = 1, #data, 16 do out[#out + 1] = encrypt_block(w, data:sub(i, i + 15)) end
  return table.concat(out)
end

function M.ecb_decrypt(key, data)
  if #data == 0 or #data % 16 ~= 0 then return nil, "tamanho inválido" end
  local w, out = expand(key), {}
  for i = 1, #data, 16 do out[#out + 1] = decrypt_block(w, data:sub(i, i + 15)) end
  local s = table.concat(out)
  local pad = s:byte(-1)
  if pad < 1 or pad > 16 then return nil, "preenchimento inválido" end
  return s:sub(1, #s - pad)
end

local function words(s, at)
  local w = {}
  for i = 0, 3 do
    local a, b, c, d = s:byte(at + i * 4, at + i * 4 + 3)
    w[i + 1] = ((a * 256 + b) * 256 + c) * 256 + d
  end
  return w
end

local function word_bytes(n)
  return string.char(band(rshift(n, 24), 255), band(rshift(n, 16), 255), band(rshift(n, 8), 255), band(n, 255))
end

local function ghash_mul(x, h)
  local z1, z2, z3, z4 = 0, 0, 0, 0
  local v1, v2, v3, v4 = h[1], h[2], h[3], h[4]
  for i = 1, 4 do
    local xi = x[i]
    for shift = 31, 0, -1 do
      if band(rshift(xi, shift), 1) == 1 then
        z1, z2, z3, z4 = bxor(z1, v1), bxor(z2, v2), bxor(z3, v3), bxor(z4, v4)
      end
      local c1, c2, c3, c4 = band(v1, 1), band(v2, 1), band(v3, 1), band(v4, 1)
      v4 = rshift(v4, 1) + c3 * 0x80000000
      v3 = rshift(v3, 1) + c2 * 0x80000000
      v2 = rshift(v2, 1) + c1 * 0x80000000
      v1 = rshift(v1, 1)
      if c4 == 1 then v1 = bxor(v1, 0xE1000000) end
    end
  end
  return { z1, z2, z3, z4 }
end

local function pad16(s) return s .. ("\0"):rep(-#s % 16) end

local function gcm_tag(w, nonce, aad, cipher)
  local h = words(encrypt_block(w, ("\0"):rep(16)), 1)
  local data = pad16(aad) .. pad16(cipher)
    .. word_bytes(0) .. word_bytes(#aad * 8) .. word_bytes(0) .. word_bytes(#cipher * 8)
  local y = { 0, 0, 0, 0 }
  for i = 1, #data, 16 do
    local b = words(data, i)
    for k = 1, 4 do y[k] = bxor(y[k], b[k]) end
    y = ghash_mul(y, h)
  end
  local e = words(encrypt_block(w, nonce .. word_bytes(1)), 1)
  local out = {}
  for k = 1, 4 do out[k] = word_bytes(bxor(y[k], e[k])) end
  return table.concat(out)
end

local function ctr(w, nonce, data)
  local out, counter = {}, 2
  for i = 1, #data, 16 do
    local ks = encrypt_block(w, nonce .. word_bytes(counter))
    for k = i, math.min(i + 15, #data) do
      out[#out + 1] = string.char(bxor(data:byte(k), ks:byte(k - i + 1)))
    end
    counter = counter + 1
  end
  return table.concat(out)
end

function M.gcm_encrypt(key, nonce, aad, data)
  local w = expand(key)
  local cipher = ctr(w, nonce, data)
  return cipher, gcm_tag(w, nonce, aad, cipher)
end

function M.gcm_decrypt(key, nonce, aad, cipher, tag)
  local w = expand(key)
  if gcm_tag(w, nonce, aad, cipher) ~= tag then return nil, "autenticação falhou" end
  return ctr(w, nonce, cipher)
end

local B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
local B64_REV = {}
for i = 1, 64 do B64_REV[B64:byte(i)] = i - 1 end

function M.b64_encode(s)
  local out = {}
  for i = 1, #s, 3 do
    local a, b, c = s:byte(i, i + 2)
    local n = a * 65536 + (b or 0) * 256 + (c or 0)
    for k, shift in ipairs({ 18, 12, 6, 0 }) do
      local v = band(rshift(n, shift), 63) + 1
      if (k == 3 and not b) or (k == 4 and not c) then
        out[#out + 1] = "="
      else
        out[#out + 1] = B64:sub(v, v)
      end
    end
  end
  return table.concat(out)
end

function M.b64_decode(s)
  s = s:gsub("[^%w%+/]", "")
  local out = {}
  for i = 1, #s, 4 do
    local n, len = 0, math.min(4, #s - i + 1)
    for k = 0, 3 do n = n * 64 + (B64_REV[s:byte(i + k) or 65] or 0) end
    out[#out + 1] = word_bytes(n):sub(2, len)
  end
  return table.concat(out)
end

return M
