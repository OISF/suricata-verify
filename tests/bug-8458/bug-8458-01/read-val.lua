local bytevars = require("suricata.bytevar")

function init(sig)
    bytevars.map(sig, "val")
    return {}
end

function thread_init()
    val = bytevars.get("val")
end

function match(args)
    if val:value() == nil then
        return 0
    end
    return 1
end
