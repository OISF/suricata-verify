#!/usr/bin/env python3
"""Generate deterministic MMS control sequences for mms-control-action-sbo-order-*.

Run from suricata-verify with Scapy installed:
  python3 util/generate_mms_sbo_order_pcaps.py --case all
  python3 util/generate_mms_sbo_order_pcaps.py --case 01-open -o /tmp/sbo-order

Cases 21 and 22 reuse the captures from 17 and 19.
"""

import argparse
from pathlib import Path

import generate_mms_cswi_trip_pcaps as mms


# Each entry is a sequence of Write requests. A tuple is one multi-item Write.
WRITES = {
    "01-open": ["SBOw", "Oper"],
    "02-close": ["SBOw", "Oper"],
    "03-direct": ["Oper"],
    "04-cancel": ["SBOw", "Cancel", "Oper"],
    "05-consumed": ["SBOw", "Oper", "Oper"],
    "06-twice": ["Oper", "Oper"],
    "07-reselect": ["SBOw", "SBOw", "Oper"],
    "08-cancel-reselect": ["SBOw", "Cancel", "SBOw", "Oper"],
    "13-outside": ["Oper"],
    "14-other-object": ["SBOw", "Oper"],
    "15-rejected": ["SBOw", "Oper"],
    "16-multi": [("SBOw", "Oper")],
    "19-multi-cancel": [("Oper", "Cancel", "SBOw", "Oper")],
}

# One TCP payload containing several complete TPKTs, each with its own invoke ID.
SEGMENTS = {
    "17-segment-consumed": ["SBOw", "Oper", "Oper"],
    "18-segment-direct": ["Oper", "SBOw", "Oper"],
}

CASES = sorted([
    *WRITES, *SEGMENTS, "09-parallel", "10-reconnect", "11-reinit", "12-ordinary",
    "20-read-sbo",
])


def control_request(invoke_id, actions, *, close=False, prefix=mms.LN_PREFIX):
    names, values = [], []
    params = dict(ctl_val=close, or_cat=mms.OR_CAT, or_ident=mms.OR_IDENT,
                  ctl_num=1, timestamp_seconds=mms.REF_TIMESTAMP + invoke_id, test=False)
    for action in actions:
        names.append(mms.object_name_domain_specific(mms.DOMAIN, f"{prefix}${action}"))
        if action == "Cancel":
            values.append(mms.control_structure_cancel(**params))
        else:
            values.append(mms.control_structure_oper(**params, oper_tm_seconds=0, check_bytes=b"\xc0"))
    body = mms.write_request_body(mms.variable_access_specification_list(names), values)
    return mms.tpkt_cotp_mms(mms.mms_confirmed_request(invoke_id, 0xA5, body))


def write(session, invoke_id, actions, *, reject=False, **kwargs):
    if isinstance(actions, str):
        actions = (actions,)
    session.client_send(control_request(invoke_id, actions, **kwargs))
    if reject:
        mms.send_write_response_failure(session, invoke_id, error_code=3)
    elif len(actions) == 1:
        mms.send_write_response_success(session, invoke_id)
    else:
        body = mms.write_response_body([mms.write_result_success()] * len(actions))
        session.server_send(mms.tpkt_cotp_mms(mms.mms_confirmed_response(invoke_id, 0xA5, body)))


def second_connection(first, parallel):
    """Keep A open for parallel flows, or reuse its four-tuple with fresh TCP ISNs."""
    if not parallel:
        first.teardown()
    second = mms.TcpSession()
    second.ts = first.ts + 1
    second.pkts = first.pkts
    if parallel:
        second.client_port += 1
    second.client_seq += 10000
    second.server_seq += 10000
    mms.start_mms_session(second)
    write(second, 2, "Oper")
    if not parallel:
        return second
    second.teardown()
    first.ts = second.ts
    write(first, 3, "Oper")
    return first


def build_case(case, output):
    session = mms.TcpSession()
    if case == "13-outside":
        session.server_ip = "10.10.10.3"
    mms.start_mms_session(session)

    if case in WRITES:
        for invoke_id, actions in enumerate(WRITES[case], 1):
            other_object = case == "14-other-object" and invoke_id == 2
            write(session, invoke_id, actions,
                  close=case in ("02-close", "06-twice"),
                  prefix="CSWI2$CO$Pos" if other_object else mms.LN_PREFIX,
                  reject=case == "15-rejected" and invoke_id == 1)
    elif case in SEGMENTS:
        requests = [control_request(i, [action]) for i, action in enumerate(SEGMENTS[case], 1)]
        session.client_send(b"".join(requests))
        for invoke_id in range(1, len(requests) + 1):
            mms.send_write_response_success(session, invoke_id)
    elif case in ("09-parallel", "10-reconnect"):
        write(session, 1, "SBOw")
        session = second_connection(session, parallel=case == "09-parallel")
    elif case == "11-reinit":
        write(session, 1, "SBOw")
        session.client_send(mms.tpkt_cotp_mms_init(0x0D, 0x60, mms.mms_initiate_request()))
        session.server_send(mms.tpkt_cotp_mms_init(0x0E, 0x61, mms.mms_initiate_response()))
        write(session, 2, "Oper")
    elif case == "12-ordinary":
        item = "LLN0$CF$NamPlt$configRev"
        mms.send_write_request(session, 1, mms.DOMAIN, item, mms.data_unsigned(7))
        mms.send_write_response_success(session, 1)
        mms.send_read_request(session, 2, mms.DOMAIN, item)
        mms.send_read_response(session, 2, mms.data_unsigned(7))
    elif case == "20-read-sbo":
        mms.send_read_request(session, 1, mms.DOMAIN, f"{mms.LN_PREFIX}$SBO")
        mms.send_read_response(session, 1, mms.data(10, b"LD0/CSWI1$CO$Pos$SBO"))
        write(session, 2, "Oper")
    else:
        raise ValueError(case)
    mms.write_capture(session, output)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--case", choices=["all", *CASES], default="all")
    parser.add_argument(
        "-o", "--output-dir", type=Path, default=mms.ALERTS_DIR / "sbo-order",
        help="parent of mms-control-action-sbo-order-*/input.pcap (default: %(default)s)",
    )
    args = parser.parse_args()
    for case in CASES if args.case == "all" else [args.case]:
        path = args.output_dir / f"mms-control-action-sbo-order-{case}" / "input.pcap"
        build_case(case, path)
        print(f"wrote {path}")


if __name__ == "__main__":
    main()
