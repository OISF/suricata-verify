Basic test for the `exec.windows` keyword. Verifies that `exec.windows: arch x86`
behind `file.data; content:"MZ"; startswith;` matches all five PE files in the
PCAP, and that a rule whose content does not match produces zero alerts.
