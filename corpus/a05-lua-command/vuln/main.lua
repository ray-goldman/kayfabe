local args = ngx.req.get_uri_args()
local task = args.task
local command = "echo " .. task
os.execute(command)
