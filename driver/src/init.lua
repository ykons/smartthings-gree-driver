local Driver = require "st.driver"
local capabilities = require "st.capabilities"
local cosock = require "cosock"
local log = require "log"
local gree = require "gree"

local POLL_SECONDS = 30
local MAX_FAILURES = 3
local CONFIRM_SECONDS = 2
local MIN_TEMP, MAX_TEMP = 16, 30

-- GWC é só frio: o modo quente não é oferecido.
local MODE_TO_GREE = { auto = 0, cool = 1, dry = 2, fanOnly = 3 }
local GREE_TO_MODE = { [0] = "auto", "cool", "dry", "fanOnly", "heat" }
local MODES = { "auto", "cool", "dry", "fanOnly" }

local FAN_TO_GREE = { auto = 0, low = 1, medium = 3, high = 5 }
local GREE_TO_FAN = { [0] = "auto", "low", "low", "medium", "high", "high" }
local FANS = { "auto", "low", "medium", "high" }

local sessions = {} -- mac -> sessão com a chave
local addresses = {} -- mac -> último IP visto
local failures = {} -- mac -> leituras seguidas com falha

local function scan_targets(driver)
  local targets = { "255.255.255.255" }
  local hub_ip = driver.environment_info and driver.environment_info.hub_ipv4
  local prefix = type(hub_ip) == "string" and hub_ip:match("^(%d+%.%d+%.%d+%.)%d+$")
  if prefix then targets[2] = prefix .. "255" end
  return targets
end

local function connect(driver, device)
  local mac = device.device_network_id
  if sessions[mac] then return sessions[mac] end
  local ip = addresses[mac] or device:get_field("ip")
  local session, err
  if ip then session, err = gree.bind(ip, mac) end
  if not session then
    -- O IP pode ter mudado: procura o aparelho pelo MAC.
    local found
    gree.scan(scan_targets(driver), 3, function(item)
      addresses[item.mac] = item.ip
      if item.mac == mac then found = item.ip end
    end)
    if not found then return nil, err or "aparelho não encontrado na rede" end
    session, err = gree.bind(found, mac)
    if not session then return nil, err end
  end
  addresses[mac] = session.ip
  device:set_field("ip", session.ip, { persist = true })
  sessions[mac] = session
  return session
end

-- Executa a operação e, se falhar, refaz o vínculo uma vez.
local function with_session(driver, device, operation)
  local err
  for _ = 1, 2 do
    local session, result
    session, err = connect(driver, device)
    if not session then return nil, err end
    result, err = operation(session)
    if result then return result end
    sessions[device.device_network_id] = nil
  end
  return nil, err
end

-- O Sono é um segundo interruptor do mesmo aparelho.
local function emit_sleep(device, active)
  local component = device.profile.components.sleep
  if not component then return end -- aparelho ainda com o perfil anterior
  device:emit_component_event(component, active and capabilities.switch.switch.on() or capabilities.switch.switch.off())
end

local function emit_state(device, state)
  if state.Pow ~= nil then
    device:emit_event(state.Pow == 1 and capabilities.switch.switch.on() or capabilities.switch.switch.off())
  end
  if state.SwhSlp ~= nil then emit_sleep(device, state.SwhSlp == 1) end
  local mode = GREE_TO_MODE[state.Mod]
  if mode then device:emit_event(capabilities.airConditionerMode.airConditionerMode(mode)) end
  local fan = GREE_TO_FAN[state.WdSpd]
  if fan then device:emit_event(capabilities.airConditionerFanMode.fanMode(fan)) end
  if type(state.SetTem) == "number" then
    device:emit_event(capabilities.thermostatCoolingSetpoint.coolingSetpoint({ value = state.SetTem, unit = "C" }))
  end
  -- O sensor vem somado de 40; zero significa que o aparelho não informa.
  if type(state.TemSen) == "number" and state.TemSen > 40 then
    device:emit_event(capabilities.temperatureMeasurement.temperature({ value = state.TemSen - 40, unit = "C" }))
  end
end

local function poll(driver, device)
  local mac = device.device_network_id
  local state, err = with_session(driver, device, gree.status)
  if state then
    failures[mac] = 0
    device:online()
    emit_state(device, state)
  else
    failures[mac] = (failures[mac] or 0) + 1
    log.warn(string.format("falha ao ler o ar %s (%d): %s", mac, failures[mac], tostring(err)))
    if failures[mac] >= MAX_FAILURES then device:offline() end
  end
end

local function send(driver, device, items)
  local ok, err = with_session(driver, device, function(session) return gree.command(session, items) end)
  if ok then
    local state = {}
    for _, item in ipairs(items) do state[item[1]] = item[2] end
    emit_state(device, state)
    -- O ar pode mudar outras funções por conta própria (o Sono cai ao desligar, por exemplo).
    device.thread:call_with_delay(CONFIRM_SECONDS, function() poll(driver, device) end, "confirmação")
  else
    log.error(string.format("comando não aplicado em %s: %s", device.device_network_id, tostring(err)))
    poll(driver, device) -- devolve o app ao estado real
  end
end

local function set_switch(value)
  return function(driver, device, command)
    if command.component ~= "sleep" then return send(driver, device, { { "Pow", value } }) end
    local items = { { "SwhSlp", value }, { "SlpMod", value } }
    -- Desligado, o ar ignora o Sono; por isso ativá-lo também liga o ar.
    if value == 1 then table.insert(items, 1, { "Pow", 1 }) end
    send(driver, device, items)
  end
end

local function set_mode(driver, device, command)
  local value = MODE_TO_GREE[command.args.mode]
  if not value then return log.warn("modo não suportado: " .. tostring(command.args.mode)) end
  send(driver, device, { { "Mod", value } })
end

local function set_fan(driver, device, command)
  local value = FAN_TO_GREE[command.args.fanMode]
  if not value then return log.warn("ventilação não suportada: " .. tostring(command.args.fanMode)) end
  -- Turbo e silencioso se sobrepõem à velocidade escolhida.
  send(driver, device, { { "WdSpd", value }, { "Tur", 0 }, { "Quiet", 0 } })
end

local function set_temperature(driver, device, command)
  local value = command.args.setpoint
  if value > 45 then value = (value - 32) * 5 / 9 end -- veio em Fahrenheit
  value = math.floor(math.max(MIN_TEMP, math.min(MAX_TEMP, value)) + 0.5)
  send(driver, device, { { "SetTem", value } })
end

local function device_init(driver, device)
  device:emit_event(capabilities.airConditionerMode.supportedAcModes(MODES, { visibility = { displayed = false } }))
  device:emit_event(capabilities.airConditionerFanMode.supportedAcFanModes(FANS, { visibility = { displayed = false } }))
  local range = capabilities.thermostatCoolingSetpoint.coolingSetpointRange
  if range then
    device:emit_event(range({ value = { minimum = MIN_TEMP, maximum = MAX_TEMP, step = 1 }, unit = "C" },
      { visibility = { displayed = false } }))
  end
  device.thread:call_with_delay(1, function() poll(driver, device) end, "primeira leitura")
  device.thread:call_on_schedule(POLL_SECONDS, function() poll(driver, device) end, "leitura periódica")
end

local function device_removed(_, device)
  local mac = device.device_network_id
  sessions[mac], addresses[mac], failures[mac] = nil, nil, nil
end

local function discover(driver, _, should_continue)
  local handled = {}
  for _, device in ipairs(driver:get_devices()) do handled[device.device_network_id] = true end
  while should_continue() do
    gree.scan(scan_targets(driver), 3, function(item)
      addresses[item.mac] = item.ip
      if handled[item.mac] then return end
      handled[item.mac] = true
      log.info(string.format("ar Gree encontrado: %s em %s", item.mac, item.ip))
      local label = "Ar Gree " .. item.mac:sub(-4):upper()
      driver:try_create_device({
        type = "LAN",
        device_network_id = item.mac,
        label = label,
        vendor_provided_label = label,
        profile = "gree-ac",
        manufacturer = "Gree",
        model = "Gree Wi-Fi",
      })
    end)
    cosock.socket.sleep(1)
  end
end

local driver = Driver("gree-ac-local", {
  discovery = discover,
  lifecycle_handlers = { init = device_init, removed = device_removed },
  capability_handlers = {
    [capabilities.switch.ID] = {
      [capabilities.switch.commands.on.NAME] = set_switch(1),
      [capabilities.switch.commands.off.NAME] = set_switch(0),
    },
    [capabilities.airConditionerMode.ID] = {
      [capabilities.airConditionerMode.commands.setAirConditionerMode.NAME] = set_mode,
    },
    [capabilities.airConditionerFanMode.ID] = {
      [capabilities.airConditionerFanMode.commands.setFanMode.NAME] = set_fan,
    },
    [capabilities.thermostatCoolingSetpoint.ID] = {
      [capabilities.thermostatCoolingSetpoint.commands.setCoolingSetpoint.NAME] = set_temperature,
    },
    [capabilities.refresh.ID] = {
      [capabilities.refresh.commands.refresh.NAME] = poll,
    },
  },
})

driver:run()
