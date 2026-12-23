-- Match on the server name of a QUIC connection.

local quic = require("suricata.quic")

function init (args)
    return {}
end

function match (args)
    local tx = quic.get_tx()
    if tx ~= nil and tx:get_sni() == "msquic.net" then
        return 1
    end
    return 0
end
