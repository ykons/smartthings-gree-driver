-- Testes do driver no LuaJIT do Neovim:
--   nvim -l test/run.lua                 testes sem rede (ar simulado)
--   nvim -l test/run.lua <ip> [<ip>...]  também lê ares reais; nunca envia comando a eles
local root = debug.getinfo(1, "S").source:sub(2):gsub("[^/\\]+$", "") .. "../driver/src/"
package.path = root .. "?.lua;" .. package.path
table.unpack = table.unpack or unpack

local U32 = 4294967296
package.loaded.bits = {
  bxor = function(a, b) return bit.bxor(a, b) % U32 end,
  band = function(a, b) return bit.band(a, b) % U32 end,
  rshift = function(a, n) return bit.rshift(a, n) % U32 end,
}
package.loaded["st.json"] = { encode = vim.json.encode, decode = vim.json.decode }
package.loaded.log = { info = function() end, warn = function() end, error = function() end }

local count = 0
local function check(name, got, want)
  count = count + 1
  if not vim.deep_equal(got, want) then
    error(("FALHOU %s\n  obtido:   %s\n  esperado: %s"):format(name, vim.inspect(got), vim.inspect(want)), 0)
  end
  print("ok  " .. name)
end
local function hex(s) return (s:gsub(".", function(c) return ("%02x"):format(c:byte()) end)) end
local function unhex(s) return (s:gsub("%x%x", function(h) return string.char(tonumber(h, 16)) end)) end

-- ---------- criptografia ----------
local aes = require "aes"
check("AES-128 FIPS-197", hex(aes.ecb_encrypt(unhex("000102030405060708090a0b0c0d0e0f"), unhex("00112233445566778899aabbccddeeff"))):sub(1, 32),
  "69c4e0d86a7b0430d8cdb78070b4c55a")
local zero = ("\0"):rep(16)
local c, t = aes.gcm_encrypt(zero, ("\0"):rep(12), "", zero)
check("GCM NIST caso 2", hex(c) .. hex(t), "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf")
for n = 0, 50 do
  local s = ("áb{}\0\255xyz"):rep(6):sub(1, n)
  assert(aes.b64_encode(s) == vim.base64.encode(s) and aes.b64_decode(vim.base64.encode(s)) == s, "base64 " .. n)
  assert(aes.ecb_decrypt("a3K8Bx%2r8Y7#xDh", aes.ecb_encrypt("a3K8Bx%2r8Y7#xDh", s)) == s, "ecb " .. n)
  local ct, tag = aes.gcm_encrypt("a3K8Bx%2r8Y7#xDh", ("n"):rep(12), "aad", s)
  assert(aes.gcm_decrypt("a3K8Bx%2r8Y7#xDh", ("n"):rep(12), "aad", ct, tag) == s, "gcm " .. n)
end
check("ida e volta de 0 a 50 bytes", true, true)
check("GCM recusa tag errada", (aes.gcm_decrypt(zero, ("\0"):rep(12), "", c, zero)), nil)

-- ---------- ar simulado ----------
local NONCE, AAD = unhex("5440784449675a516c5e6313"), "qualcomm-test"
local GCM_KEY, ECB_KEY = "{yxAHAY_Lm6pbC/<", "a3K8Bx%2r8Y7#xDh"
local ac = { ip = "10.0.0.5", mac = "aabbccddeeff", key = "0123456789abcdef", mode = "gcm", online = true, cmds = {},
  state = { Pow = 0, Mod = 1, SetTem = 22, TemSen = 68, WdSpd = 0, Tur = 0, Quiet = 0 } }

local function seal(name, key, obj)
  local s = vim.json.encode(obj)
  if name == "ecb" then return { t = "pack", pack = vim.base64.encode(aes.ecb_encrypt(key, s)) } end
  local ct, tag = aes.gcm_encrypt(key, NONCE, AAD, s)
  return { t = "pack", pack = vim.base64.encode(ct), tag = vim.base64.encode(tag) }
end
function ac:handle(raw, target)
  if not self.online or (target ~= self.ip and target ~= "255.255.255.255") then return end
  local m = vim.json.decode(raw)
  if m.t == "scan" then return vim.json.encode(seal("ecb", ECB_KEY, { t = "dev", mac = self.mac })) end
  if (m.tag ~= nil) ~= (self.mode == "gcm") then return end
  local function open(key)
    local data = vim.base64.decode(m.pack)
    local s
    if self.mode == "gcm" then s = aes.gcm_decrypt(key, NONCE, AAD, data, vim.base64.decode(m.tag))
    else s = aes.ecb_decrypt(key, data) end
    local ok, v = pcall(vim.json.decode, s or "")
    return ok and v or nil
  end
  local generic = self.mode == "gcm" and GCM_KEY or ECB_KEY
  local req = open(generic)
  if req and req.t == "bind" then
    return vim.json.encode(seal(self.mode, generic, { t = "bindok", mac = self.mac, key = self.key, r = 200 }))
  end
  req = open(self.key)
  if not req then return end
  if req.t == "status" then
    local dat = {}
    for i, k in ipairs(req.cols) do dat[i] = self.state[k] end
    return vim.json.encode(seal(self.mode, self.key, { t = "dat", cols = req.cols, dat = dat, r = 200 }))
  end
  table.insert(self.cmds, { opt = req.opt, p = req.p })
  for i, k in ipairs(req.opt) do self.state[k] = req.p[i] end
  -- Como no aparelho real: sem Sono com o ar desligado ou em ventilar.
  if self.state.Pow == 0 or self.state.Mod == 3 then self.state.SwhSlp, self.state.SlpMod = 0, 0 end
  return vim.json.encode(seal(self.mode, self.key, { t = "res", r = 200, opt = req.opt, p = req.p }))
end

-- ---------- sockets: simulado ou UDP real ----------
local real, clock = false, 0
local function fake_udp()
  local q = {}
  return {
    setsockname = function() return 1 end, settimeout = function() end, setoption = function() end, close = function() end,
    sendto = function(_, d, ip) local r = ac:handle(d, ip); if r then q[#q + 1] = r end end,
    receivefrom = function() clock = clock + 0.5; local d = table.remove(q, 1); if d then return d, ac.ip, 7000 end; return nil, "timeout" end,
  }
end
local function real_udp()
  local u, q, wait = vim.uv.new_udp(), {}, 1
  return {
    setsockname = function(_, ip, port) u:bind(ip, port); u:recv_start(function(_, d, a) if d then q[#q + 1] = { d, a.ip } end end); return 1 end,
    settimeout = function(_, s) wait = s end,
    setoption = function() u:set_broadcast(true) end,
    sendto = function(_, d, ip, port)
      assert(not (d:find('"cmd"', 1, true)))
      u:send(d, ip, port, function() end)
    end,
    receivefrom = function()
      vim.wait(wait * 1000, function() return #q > 0 end, 5)
      local m = table.remove(q, 1)
      if m then return m[1], m[2], 7000 end
      return nil, "timeout"
    end,
    close = function() u:close() end,
  }
end
package.loaded.cosock = { socket = {
  udp = function() return real and real_udp() or fake_udp() end,
  gettime = function() return real and vim.uv.hrtime() / 1e9 or clock end,
  sleep = function(s) clock = clock + s end,
} }

-- ---------- SDK simulado; carrega o init.lua verdadeiro ----------
local function attr(name) return setmetatable({ on = function() return { name, "on" } end, off = function() return { name, "off" } end },
  { __call = function(_, v) return { name, type(v) == "table" and v.unit and v.value or v } end }) end
local function cap(id, attrs, cmds)
  local r = { ID = id, commands = {} }
  for _, a in ipairs(attrs) do r[a] = attr(a) end
  for _, n in ipairs(cmds) do r.commands[n] = { NAME = n } end
  return r
end
package.loaded["st.capabilities"] = {
  switch = cap("switch", { "switch" }, { "on", "off" }),
  airConditionerMode = cap("airConditionerMode", { "airConditionerMode", "supportedAcModes" }, { "setAirConditionerMode" }),
  airConditionerFanMode = cap("airConditionerFanMode", { "fanMode", "supportedAcFanModes" }, { "setFanMode" }),
  thermostatCoolingSetpoint = cap("thermostatCoolingSetpoint", { "coolingSetpoint", "coolingSetpointRange" }, { "setCoolingSetpoint" }),
  temperatureMeasurement = cap("temperatureMeasurement", { "temperature" }, {}),
  refresh = cap("refresh", {}, { "refresh" }),
}
local driver
package.loaded["st.driver"] = function(_, template)
  driver = template
  driver.created, driver.devices = {}, {}
  driver.environment_info = { hub_ipv4 = "10.0.0.2" }
  driver.get_devices = function(self) return self.devices end
  driver.try_create_device = function(self, d) table.insert(self.created, d) end
  driver.run = function() end
  return driver
end
dofile(root .. "init.lua")

local function new_device(mac)
  local d = { device_network_id = mac, fields = {}, events = {}, scheduled = {} }
  d.get_field = function(s, k) return s.fields[k] end
  d.set_field = function(s, k, v) s.fields[k] = v end
  d.emit_event = function(s, e) s.events[e[1]] = e[2] end
  d.profile = { components = { main = { id = "main" }, sleep = { id = "sleep" } } }
  d.emit_component_event = function(s, c, e) s.events[c.id .. "." .. e[1]] = e[2] end
  d.online = function(s) s.health = "online" end
  d.offline = function(s) s.health = "offline" end
  d.thread = { call_with_delay = function(_, _, f) d.delayed = f end, call_on_schedule = function(_, s, f) d.scheduled = { s, f } end }
  return d
end
local function run(d, c1, c2, args, component)
  driver.capability_handlers[c1][c2](driver, d, { component = component or "main", args = args or {} })
end

local n = 0
driver.discovery(driver, {}, function() n = n + 1; return n <= 2 end)
check("descoberta cria o ar uma única vez", #driver.created, 1)
check("descoberta usa o MAC como identificador", driver.created[1].device_network_id, ac.mac)

for _, mode in ipairs({ "gcm", "ecb" }) do
  ac.mode, ac.cmds, ac.online = mode, {}, true
  ac.state = { Pow = 0, Mod = 1, SetTem = 22, TemSen = 68, WdSpd = 0, Tur = 0, Quiet = 0, SwhSlp = 0, SlpMod = 0 }
  local d = new_device(ac.mac)
  driver.lifecycle_handlers.init(driver, d)
  d.delayed()
  check(mode .. ": leitura", { d.events.switch, d.events.airConditionerMode, d.events.coolingSetpoint, d.events.temperature, d.events.fanMode, d.health },
    { "off", "cool", 22, 28, "auto", "online" })
  run(d, "switch", "on")
  run(d, "airConditionerMode", "setAirConditionerMode", { mode = "dry" })
  run(d, "thermostatCoolingSetpoint", "setCoolingSetpoint", { setpoint = 23.4 })
  run(d, "thermostatCoolingSetpoint", "setCoolingSetpoint", { setpoint = 5 })
  run(d, "thermostatCoolingSetpoint", "setCoolingSetpoint", { setpoint = 77 })
  run(d, "airConditionerFanMode", "setFanMode", { fanMode = "high" })
  run(d, "airConditionerMode", "setAirConditionerMode", { mode = "heat" })
  check(mode .. ": comandos enviados (quente é ignorado)", ac.cmds, {
    { opt = { "Pow" }, p = { 1 } }, { opt = { "Mod" }, p = { 2 } }, { opt = { "SetTem" }, p = { 23 } },
    { opt = { "SetTem" }, p = { 16 } }, { opt = { "SetTem" }, p = { 25 } }, { opt = { "WdSpd", "Tur", "Quiet" }, p = { 5, 0, 0 } } })
  check(mode .. ": app reflete os comandos", { d.events.switch, d.events.airConditionerMode, d.events.coolingSetpoint, d.events.fanMode }, { "on", "dry", 25, "high" })

  ac.state.Pow, ac.state.Mod, ac.cmds = 0, 1, {}
  local function sleep_state() return { d.events.switch, d.events["sleep.switch"], ac.state.SwhSlp } end
  run(d, "switch", "on", nil, "sleep"); d.delayed()
  check(mode .. ": Sono liga o ar e ativa o sono", { ac.cmds[1], sleep_state() },
    { { opt = { "Pow", "SwhSlp", "SlpMod" }, p = { 1, 1, 1 } }, { "on", "on", 1 } })
  run(d, "switch", "off", nil, "sleep"); d.delayed()
  check(mode .. ": desativar o Sono mantém o ar ligado", { ac.cmds[2], sleep_state() },
    { { opt = { "SwhSlp", "SlpMod" }, p = { 0, 0 } }, { "on", "off", 0 } })
  run(d, "switch", "on", nil, "sleep")
  run(d, "switch", "off"); d.delayed()
  check(mode .. ": desligar o ar encerra o Sono no app", sleep_state(), { "off", "off", 0 })
  run(d, "airConditionerMode", "setAirConditionerMode", { mode = "fanOnly" })
  run(d, "switch", "on", nil, "sleep"); d.delayed()
  check(mode .. ": Sono recusado em ventilar volta a desligado", sleep_state(), { "on", "off", 0 })
  local components = d.profile.components
  d.profile.components = { main = components.main }
  run(d, "refresh", "refresh")
  check(mode .. ": perfil sem Sono não quebra a leitura", d.health, "online")
  d.profile.components = components

  ac.key, ac.ip = "fedcba98765432" .. (mode == "gcm" and "10" or "99"), ac.ip == "10.0.0.5" and "10.0.0.9" or "10.0.0.5"
  run(d, "refresh", "refresh")
  check(mode .. ": recupera após troca de IP e chave", { d.health, d.fields.ip }, { "online", ac.ip })
  ac.online = false
  for _ = 1, 3 do d.scheduled[2]() end
  check(mode .. ": fica offline após 3 falhas", d.health, "offline")
  ac.online = true
  d.scheduled[2]()
  check(mode .. ": volta a ficar online", d.health, "online")
  driver.lifecycle_handlers.removed(driver, d)
end

-- ---------- ares reais, só leitura ----------
if #arg > 0 then
  real = true
  local gree = require "gree"
  local found = {}
  gree.scan(arg, 2, function(i) found[i.ip] = i.mac end)
  for _, ip in ipairs(arg) do
    assert(found[ip], "sem resposta de " .. ip)
    local session = assert(gree.bind(ip, found[ip]))
    local s = assert(gree.status(session))
    count = count + 1
    print(("ok  ar real %s (%s, %s): Pow=%s Mod=%s SetTem=%s TemSen=%s WdSpd=%s SwhSlp=%s"):format(ip, found[ip], session.cipher, s.Pow, s.Mod, s.SetTem, s.TemSen, s.WdSpd, s.SwhSlp))
  end
end
print(count .. " verificações passaram")
