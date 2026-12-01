local action = ngx.var.arg_action
local actions = { status = function() return "ok" end, version = function() return "1" end }
local handler = actions[action]
if handler then return handler() end
return nil
