local task = ngx.req.get_uri_args().task
local actions = { status = function() return "ready" end, version = function() return "1" end }
local handler = actions[task]
if not handler then return nil end
return handler()
