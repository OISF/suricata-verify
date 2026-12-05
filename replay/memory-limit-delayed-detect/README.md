With live capture, a memory limit and detect.delayed-detect, the rules
load after the startup memory check, so Suricata warns that the
estimate leaves out the detection engine. Once the rules load, it
updates the estimate and logs it against the limit.
