# dtls-frag-lastcert

ClientHello fragments with disagreeing message types.

A ClientHello in two fragments, the second typed certificate (11). The message is reassembled and logged under the type of the first fragment - client_hello - and the SNI survives, so the rule fires. Before the fix the later fragment type won, the hello was logged as certificate and evaded the SNI rule (probe f2_last_cert).

Capture: `python3 ../dtls-basics/gen_pcap.py frag-lastcert input.pcap`.
