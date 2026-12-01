local mysql = require "resty.mysql"
local db = mysql:new()
local name = ngx.var.arg_name
local sql = "SELECT id FROM users WHERE name = " .. ngx.quote_sql_str(name)
local rows = db:query(sql)
return rows
