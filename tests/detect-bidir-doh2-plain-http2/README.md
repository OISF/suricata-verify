# Description

A `doh2` transactional (`=>`) rule on a **plain HTTP/2** flow, with the
fast pattern on the HTTP half:

```
alert doh2 any any => any any (msg:"doh2 pair on plain http2 must not alert";
    http.stat_code; content:"200"; fast_pattern; dns.query; content:"example";
    sid:1; rev:1;)
```

The flow never becomes DOH2, so `DetectGetInnerTx()` has no DNS transaction for
the `dns.query` engine. That engine must leave the pair pending; the HTTP half
alone (the 200 response) must not complete it and alert.

Uses the plain HTTP/2 exchange from `detect-bidir-http2`; the pcap is produced
by the copied `gen_input_pcap.py`.

https://redmine.openinfosecfoundation.org/issues/9087
