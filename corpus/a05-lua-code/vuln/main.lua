local script = ngx.var.arg_script
local chunk = load(script)
return chunk
