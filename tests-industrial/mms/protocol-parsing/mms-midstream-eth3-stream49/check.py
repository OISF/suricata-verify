"""Compare the stream-49 EVE output with the independently decoded PCAP."""
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path


def digest(lines):
    return hashlib.sha256("".join(sorted(lines)).encode()).hexdigest()


def check(eve):
    capture = Path(__file__).with_name("input.pcap")
    expected = "ca81c2ac424480c8c2706e15df82eee591ec235fd531bdef2230022fbf06db16"
    if hashlib.sha256(capture.read_bytes()).hexdigest() != expected:
        sys.exit("Unexpected stream-49 PCAP. See README.md for the extraction command.")

    requests, responses = Counter(), Counter()
    reports = []
    with open(eve, encoding="utf-8") as lines:
        for line in lines:
            event = json.loads(line)
            if event["event_type"] != "iec61850_mms":
                continue
            pdu = event["iec61850_mms"]
            if pdu["service"] == "read":
                target = requests if pdu["pdu_type"] == "confirmed_request" else responses
                target[pdu["invoke_id"]] += 1
            elif pdu["service"] == "information_report":
                report = pdu["iec61850_report"]
                reports.append(f"{report['rpt_id']}\t{report['time_of_entry']}\t{pdu['result_count']}\n")

    if len(requests) != 252 or requests != responses or any(n != 1 for n in requests.values()):
        sys.exit(f"Expected 252 unique Read pairs, got {len(requests)} request IDs "
                 f"and {len(responses)} response IDs")
    # TShark-derived digests retain multiplicities without embedding site identifiers.
    if digest(f"{key}\n" for key in requests) != "5b20563a3da3e850353524c87da75a2ccbffff3f0fbd93b637f180d19f993af5":
        sys.exit("Read invoke IDs differ from the capture")
    if digest(reports) != "ee59b72f3030170357ea41338da19ef9f4340b8ed2f8436ed31afb9fff27be2b":
        sys.exit("Report IDs, timestamps, result counts or multiplicities differ from the capture")


if __name__ == "__main__":
    check(sys.argv[1])
