# tls.first_message_not_client_hello: IPS drop

Redmine ticket: 9526

Same pcap as tls-first-message-not-client-hello-9526. A drop rule on the event blocks each bad flow on the
packet that carries the deciding byte (the record type, or the first body byte
of the first record), so no later client payload is forwarded. Valid
ClientHellos are never blocked by it.

exception-policy is set to ignore: with the default (auto), IPS mode drops a flow
whose parser errors before any rule runs. That drop is correct, but it is not
what this test checks.
