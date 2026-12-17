-- Read the server name of a QUIC connection from lua.
--
-- suricata.tls only answers for a TLS flow, so a QUIC connection needs its
-- own library. Matches when the name in the handshake is the one expected.
--
-- The script hangs off the ja3 buffer because QUIC registers no rule hooks,
-- so there is no quic:<state> to attach to - suricata.ja3 is the only way to
-- have a script run with a QUIC transaction in hand.

local ja3 = require("suricata.ja3")
local quic = require("suricata.quic")

function init (args)
    ja3.enable_ja3()
    local needs = {}
    needs["ja3"] = true
    return needs
end

function match(args)
    local tx = quic.get_tx()
    if tx == nil then
        return 0
    end

    if tx:get_sni() == "msquic.net" then
        return 1
    end

    return 0
end
