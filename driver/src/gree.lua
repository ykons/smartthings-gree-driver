-- Protocolo local da Gree: JSON cifrado sobre UDP 7000.
-- As chaves genéricas abaixo são públicas e iguais em todos os aparelhos; a chave
-- de cada ar vem do "bind" e fica só na memória.
local cosock = require "cosock"
local json = require "st.json"
local aes = require "aes"
local socket = cosock.socket

local M = { PORT = 7000, TIMEOUT = 2, TRIES = 3 }

M.COLS = { "Pow", "Mod", "SetTem", "TemSen", "WdSpd", "Tur", "Quiet", "SwhSlp" }

local NONCE = "\x54\x40\x78\x44\x49\x67\x5a\x51\x6c\x5e\x63\x13"
local AAD = "qualcomm-test"

local CIPHERS = {
  gcm = {
    generic = "{yxAHAY_Lm6pbC/<",
    seal = function(key, text)
      local data, tag = aes.gcm_encrypt(key, NONCE, AAD, text)
      return aes.b64_encode(data), aes.b64_encode(tag)
    end,
    open = function(key, msg)
      if not msg.tag then return nil, "sem tag" end
      return aes.gcm_decrypt(key, NONCE, AAD, aes.b64_decode(msg.pack), aes.b64_decode(msg.tag))
    end,
  },
  ecb = {
    generic = "a3K8Bx%2r8Y7#xDh",
    seal = function(key, text) return aes.b64_encode(aes.ecb_encrypt(key, text)) end,
    open = function(key, msg) return aes.ecb_decrypt(key, aes.b64_decode(msg.pack)) end,
  },
}

local function decode(text)
  if type(text) ~= "string" then return nil end
  local ok, value = pcall(json.decode, text)
  if ok and type(value) == "table" then return value end
end

local function open(name, key, msg)
  if type(msg) ~= "table" or type(msg.pack) ~= "string" then return nil end
  local ok, text = pcall(CIPHERS[name].open, key, msg)
  if ok and text then return decode(text) end
end

local function new_socket(timeout)
  local s = assert(socket.udp())
  assert(s:setsockname("0.0.0.0", 0))
  s:settimeout(timeout)
  return s
end

-- Envia um pacote e espera a resposta do próprio aparelho que "accept" reconhecer.
local function exchange(ip, name, key, mac, index, payload, accept)
  local pack, tag = CIPHERS[name].seal(key, json.encode(payload))
  local msg = json.encode({ cid = "app", i = index, t = "pack", uid = 0, tcid = mac, pack = pack, tag = tag })
  local s = new_socket(M.TIMEOUT)
  local result, err = nil, "sem resposta"
  for _ = 1, M.TRIES do
    s:sendto(msg, ip, M.PORT)
    local data, from = s:receivefrom()
    while data do
      if from == ip then
        local reply = open(name, key, decode(data))
        if reply and accept(reply) then
          result, err = reply, nil
          break
        end
        err = "resposta inválida"
      end
      data, from = s:receivefrom()
    end
    if result then break end
  end
  s:close()
  return result, err
end

-- Procura aparelhos; chama found({mac, ip}) uma vez para cada um.
function M.scan(targets, seconds, found)
  local s = new_socket(0.5)
  s:setoption("broadcast", true)
  for _, target in ipairs(targets) do s:sendto('{"t":"scan"}', target, M.PORT) end
  local seen, deadline = {}, socket.gettime() + seconds
  while socket.gettime() < deadline do
    local data, ip = s:receivefrom()
    local msg = data and decode(data)
    if msg then
      local info = open("gcm", CIPHERS.gcm.generic, msg) or open("ecb", CIPHERS.ecb.generic, msg)
      local mac = info and (info.mac or info.cid)
      if type(mac) == "string" and mac:match("^%x+$") and #mac == 12 and not seen[mac] then
        seen[mac] = true
        found({ mac = mac:lower(), ip = ip })
      end
    end
  end
  s:close()
end

-- Obtém a chave do aparelho. Firmwares novos só respondem em GCM; os antigos, em ECB.
function M.bind(ip, mac)
  for _, name in ipairs({ "gcm", "ecb" }) do
    local reply = exchange(ip, name, CIPHERS[name].generic, mac, 1, { mac = mac, t = "bind", uid = 0 },
      function(r) return r.t == "bindok" and type(r.key) == "string" and #r.key == 16 end)
    if reply then return { ip = ip, mac = mac, cipher = name, key = reply.key } end
  end
  return nil, "o aparelho não aceitou o vínculo"
end

function M.status(session)
  local reply, err = exchange(session.ip, session.cipher, session.key, session.mac, 0,
    { cols = M.COLS, mac = session.mac, t = "status" },
    function(r) return r.t == "dat" and type(r.cols) == "table" and type(r.dat) == "table" end)
  if not reply then return nil, err end
  local state = {}
  for i, name in ipairs(reply.cols) do state[name] = reply.dat[i] end
  return state
end

-- pairs_list: { {"Pow", 1}, {"SetTem", 23} }
function M.command(session, pairs_list)
  local opt, p = {}, {}
  for i, item in ipairs(pairs_list) do opt[i], p[i] = item[1], item[2] end
  local reply, err = exchange(session.ip, session.cipher, session.key, session.mac, 0,
    { opt = opt, p = p, t = "cmd" },
    function(r) return r.t == "res" end)
  if not reply then return nil, err end
  if reply.r ~= 200 then return nil, "comando recusado: " .. tostring(reply.r) end
  return true
end

return M
