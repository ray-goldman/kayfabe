-- A small CLI app using explicit command dispatch instead of dynamic code or shell calls.
local commands = {}

commands.help = function()
  return "Commands: help, status, greet NAME, add INTEGER INTEGER"
end

commands.status = function()
  return "service: ready"
end

commands.greet = function(name)
  if type(name) ~= "string" or #name < 1 or #name > 40 or not name:match("^[A-Za-z0-9 _-]+$") then
    return nil, "NAME must be 1-40 letters, digits, spaces, underscores or hyphens"
  end
  return "Hello, " .. name
end

commands.add = function(left, right)
  if type(left) ~= "string" or type(right) ~= "string" or
      not left:match("^%-?%d+$") or not right:match("^%-?%d+$") then
    return nil, "Both values must be decimal integers"
  end
  local a, b = tonumber(left), tonumber(right)
  if not a or not b or math.abs(a) > 1000000 or math.abs(b) > 1000000 then
    return nil, "Values must be between -1000000 and 1000000"
  end
  return tostring(a + b)
end

local command = arg[1] or "help"
local handler = commands[command]
if not handler then
  io.stderr:write("Unknown command. Run 'help' for the list.\n")
  os.exit(2)
end

local result, err = handler(arg[2], arg[3])
if not result then
  io.stderr:write(err .. "\n")
  os.exit(2)
end
io.write(result .. "\n")
