# CIDR Dataset Tests

This directory contains suricata-verify tests for the `cidr` dataset type. CIDR
datasets store IPv4 and IPv6 CIDR blocks in radix trees and are queried via the
`ip.src` or `ip.dst` sticky buffers using `dataset:isset` or `dataset:isnotset`.

The dataset file format is plain text, one CIDR notation per line (e.g.
`192.168.0.0/16`, `fc00::/7`).

## Test Overview

Tests are grouped by what they cover:

- 01-10 -- basic type behavior (isset/isnotset for IPv4, IPv6, mixed,
  host-exact precision, boundary conditions, empty dataset)
- 11-12, 20-21 -- rule-load rejection of `set`/`unset` on CIDR
  datasets (CIDR is read-only from the rule path)
- 13-14, 25 -- rule-load rejection of `save`, `state` and `datarep`
- 16 -- Lua cannot get a CIDR dataset
- 27 -- CIDR-dataset equivalent of the luaxform IP->CIDR-string pattern
  used by `tests/lua/lua-transform-09`, reusing that test's pcap and
  assertions
- 28 -- unix-socket admin end-to-end (`dataset-add`, `dataset-remove`,
  `dataset-clear`, `dataset-lookup`) against a preloaded CIDR set
- 29 -- rule-load rejection when a sticky buffer other than
  `ip.src`/`ip.dst` is combined with `type cidr`
- 30-33 -- rule-load rejection for rules that use a CIDR set without
  naming its type
- 34 -- a load file larger than the memcap fails the set
- 35 -- unix-socket add, remove and lookup with nested prefixes,
  duplicates, missing entries and the memcap
- 36-37 -- rules without `type cidr` match against an existing set
- 38-40 -- unix-socket remove with neighboring and nested ranges, and
  `dataset-clear`
- 41-42 -- invalid lines and accepted formats in a load file
- 43 -- the hashsize limits do not apply
- 44 -- IPv4 ranges written in IPv6 form

### datasets-cidr-01-ipv4-isset

Basic IPv4 isset test. Five DNS packets are sent to 8.8.8.8 with varying source
IPs. The CIDR file `rfc1918.lst` contains the three RFC1918 blocks. Three source
addresses (192.168.1.5, 10.0.0.50, 172.17.0.1) fall within those blocks and
trigger sid:1. The remaining two (1.2.3.4, 203.0.113.1) are public and do not.

Generates: `input-ipv4.pcap` (shared by tests 02, 03, 04, 08, 10, 16, 36,
37, 44)

### datasets-cidr-02-ipv4-isnotset

Inverts test 01. Uses `isnotset` so sid:1 fires for the two public source IPs
(1.2.3.4 and 203.0.113.1) that are not covered by `rfc1918.lst`. Reuses
`../datasets-cidr-01-ipv4-isset/input-ipv4.pcap`.

### datasets-cidr-03-ipv4-dst

Matches on `ip.dst` instead of `ip.src`. All five packets in the shared pcap
go to 8.8.8.8, which falls inside `8.8.0.0/16` as loaded from `google-dns.lst`.
All five packets trigger sid:1. Reuses `../datasets-cidr-01-ipv4-isset/input-ipv4.pcap`.

### datasets-cidr-04-multi-rule

Two rules reference the same dataset simultaneously. Sid:1 uses `ip.src` isset
and fires for the three RFC1918 source addresses. Sid:2 uses `ip.dst` isnotset
and fires for all five packets because 8.8.8.8 is a public address not covered
by the RFC1918 dataset. Total alert count is 8. Reuses the shared ipv4 pcap.

### datasets-cidr-05-ipv6-isset

Basic IPv6 isset test. Four DNS packets carry IPv6 source addresses. The CIDR
file `ula.lst` contains `fc00::/7`, which covers all ULA addresses. Both
`fc00::1` and `fd12:3456::1` fall within `fc00::/7`; `2001:db8::1` and
`fe80::1` do not.

Generates: `input-ipv6.pcap` (shared by test 06)

### datasets-cidr-06-ipv6-isnotset

Inverts test 05. Uses `isnotset` so sid:1 fires for the two non-ULA source
addresses (2001:db8::1 and fe80::1). Reuses
`../datasets-cidr-05-ipv6-isset/input-ipv6.pcap`.

### datasets-cidr-07-mixed

A single CIDR file `mixed.lst` contains both an IPv4 block (`192.168.0.0/16`)
and an IPv6 block (`fc00::/7`). The pcap contains three packets: an IPv4 packet
from 192.168.1.5, an IPv6 packet from fc00::1, and an IPv4 packet from 1.2.3.4.
Only the first two match.

Generates: `input-mixed.pcap`

### datasets-cidr-08-host-exact

Tests `/32` precision. The file `host32.lst` contains only `192.168.1.5/32`.
From the five-packet shared pcap, only the packet sourced from exactly
192.168.1.5 matches. The other two RFC1918 sources (10.0.0.50 and 172.17.0.1)
do not match despite being private addresses. Reuses the shared ipv4 pcap.

### datasets-cidr-09-boundary

Tests the exact boundary of `192.168.0.0/16`. Four packets probe the first
address of the range (192.168.0.0), the last address (192.168.255.255), one
address above it (192.169.0.1), and the address just below (192.167.255.255).
Sid:1 (isset) fires for the two in-range addresses; sid:2 (isnotset) fires for
the two out-of-range addresses.

Generates: `input-boundary.pcap`

### datasets-cidr-10-empty

Tests behavior with an empty CIDR file. The `empty.lst` file contains no
entries. Sid:1 (isset) never fires because no IP can match an empty dataset.
Sid:2 (isnotset) fires for all five packets from the shared ipv4 pcap because
every IP is absent from the empty dataset. Reuses the shared ipv4 pcap.

### datasets-cidr-11-set-reject

Rule uses `dataset:set` on a CIDR dataset. Rule load must fail with
`'set'/'unset' is not supported for CIDR datasets`. `--engine-analysis`,
no pcap, `exit-code: 1`. CIDR is read-only from the rule path; writes
go through the `dataset-add` unix socket command.

### datasets-cidr-12-unset-reject

Same shape as 11, using `dataset:unset` instead of `set`. Same expected
error message.

### datasets-cidr-13-save-reject

Rule uses the `save` option on a CIDR dataset. Rule load must fail with
`save/state is not supported for CIDR datasets`. Test runs
`--engine-analysis` (no pcap) and greps the log for that exact string;
requires `exit-code: 1`.

### datasets-cidr-14-state-reject

Same shape as 13, using the `state` option instead of `save`. Same
expected error message.

### datasets-cidr-16-lua

Two rules. Sid:1 is a standard CIDR `isset` against `cidr.lst`. Sid:2
uses `lua:cidr-check.lua`, whose `thread_init` calls
`dataset:get("rfc1918-cidr")`. Lua dataset access supports only string
sets, so the get fails with `dataset not found`, the script logs it, and
sid:2 never fires. `--runmode single` keeps it to one log line. Uses
`--set default-rule-path=.` so the Lua script is found relative to the
test directory. Reuses the shared ipv4 pcap.

### datasets-cidr-20-ipv6-set-reject

IPv6 mirror of test 11. `dataset:set` on IPv6 rejected at rule load
with the same error.

### datasets-cidr-21-ipv6-unset-reject

IPv6 mirror of test 12. `dataset:unset` on IPv6 rejected at rule load
with the same error.

### datasets-cidr-25-datarep-cidr-reject

A valid rule and a rule using the `datarep` keyword with `type cidr`.
The second fails with `datarep does not support type cidr`, and the
summary line shows 1 rule loaded and 1 failed. `--engine-analysis`, no
pcap, `exit-code: 1`.

### datasets-cidr-27-luaxform-equivalent

Demonstrates that a CIDR-dataset `isset` match replaces the
luaxform-based IP->CIDR-string pattern used by
`tests/lua/lua-transform-09`, without per-packet Lua invocation. Two
rules mirror lua-transform-09's semantics:

- sid:1 uses `ip.src` with `net-src.lst` containing `10.20.48.0/24`
- sid:2 uses `ip.dst` with `net-dst.lst` containing `10.50.0.0/16`

Reuses `../../lua/lua-transform-01/test.pcap` (the same pcap that
lua-transform-09 loads via `../lua-transform-01/test.pcap`) and
asserts the same 4+4 alert counts.

### datasets-cidr-28-admin

End-to-end coverage of the unix-socket admin path for CIDR datasets.
Suricata starts in `--unix-socket` mode with a rule declaring
`admin-cidr` preloaded from `preload.lst` (`10.0.0.0/24`). The
`unix-commands` block issues, in order:

1. `dataset-lookup admin-cidr cidr 10.0.0.5` -- expects the preload
   to hit ("item found in set").
2. `dataset-add admin-cidr cidr 192.168.1.0/24` -- expects OK.
3. `dataset-lookup admin-cidr cidr 192.168.1.10` -- expects the
   just-added entry to hit.
4. `dataset-remove admin-cidr cidr 192.168.1.0/24` -- expects OK.
5. `dataset-lookup admin-cidr cidr 192.168.1.10` -- expects a miss
   after remove.
6. `dataset-clear admin-cidr cidr` -- expects OK.
7. `dataset-lookup admin-cidr cidr 10.0.0.5` -- expects a miss after
   clear (verifies the preload was wiped too).

Checks filter `sc.json` for two `item found in set` messages, two
`item not found in set` messages, and five `return: OK` responses
(add + remove + clear + the two successful lookups).

Directory name is shortened to `datasets-cidr-28-admin` to keep the
`output/socket` path under the 108-byte sun_path limit on Linux.

### datasets-cidr-29-buffer-reject

Rule attaches `dataset:isset,my-cidr,type cidr,load cidr.lst` to the
`http.host` sticky buffer. Rule load must fail with
`CIDR datasets require the ip.src or ip.dst sticky buffer`.
`--engine-analysis`, no pcap, `exit-code: 1`.

### datasets-cidr-30-untyped-reject

Sid:1 defines set `s` with `type cidr`. Three more rules use `s`
without naming a type: `set` on `ip.src`, `unset` on `ip.dst`, and
`isnotset` on `http.host`. All three fail, with the `set`/`unset` and
sticky-buffer errors, and the summary line shows 1 rule loaded and 3
failed. `--engine-analysis`, no pcap, `exit-code: 1`.

### datasets-cidr-31-yaml-reject

Set `ycidr` is defined in the config with `--set datasets.ycidr.*`
rather than in a rule. An `isset` rule on `ip.src` loads; `set` on
`ip.src` and `isnotset` on `dns.query` fail. `--engine-analysis`, no
pcap, `exit-code: 1`.

### datasets-cidr-32-json-reject

Sid:1 defines CIDR set `s`. Two rules use `s` with `format json` and
`format ndjson` and fail with `CIDR datasets are not supported in JSON
context (s)`. `--engine-analysis`, no pcap, `exit-code: 1`.

### datasets-cidr-33-datarep-untyped

Sid:1 defines CIDR set `s`. A `datarep` rule on `s` with no type fails
with `datarep does not support CIDR dataset 's'`. `--engine-analysis`,
no pcap, `exit-code: 1`.

### datasets-cidr-34-memcap-load

Three sets load files against a memcap. Three IPv4 entries fit in a
memcap of 384 bytes (128 each); with 383 bytes the set fails to load,
as does a set of two IPv6 entries (192 each). The log shows two
`dataset too large for set memcap` errors, and the summary line shows
1 rule loaded and 2 failed. `--engine-analysis`, no pcap,
`exit-code: 1`.

### datasets-cidr-35-nested

Unix-socket test on a set preloaded with `10.0.0.0/24` and
`2001:db8::/48`, memcap 384. It adds `10.0.0.0/16`, a shorter prefix at
the same address, twice (added, then already in set) and checks a lookup
inside the /16. Adding `192.168.0.0/16` fills the IPv4 memcap, so
`172.16.0.0/12` fails, and adding `192.168.0.0/16` again still returns
`data already in set`. Removing `10.0.0.0/16` leaves the /24 in place:
`10.0.5.1` no longer matches and `10.0.0.5` still does. Removing
`10.0.0.0/16` again, or `172.16.0.0/12`, which was never added, returns
`failed to remove data`. Removals must not log a notice. The same add,
duplicate add, remove and second remove run for `2001:db8::/32` under
the /48.

### datasets-cidr-36-untyped-match

Sid:1 defines set `s` with `type cidr`; sid:2 uses `isnotset` on `s`
with no type. Sid:1 fires for the three RFC1918 sources and sid:2 for
the two public ones. Reuses the shared ipv4 pcap.

### datasets-cidr-37-yaml-match

Set `ycidr` is defined in the config, as in test 31. An `isset` rule
on `ip.src` with no type fires for the three RFC1918 sources. Reuses
the shared ipv4 pcap.

### datasets-cidr-38-remove-neighbor

Unix-socket test on a set preloaded with three /24 ranges next to each
other and three /48 ranges next to each other. It removes the first,
middle and last range in turn, looks up an address in all three after
each removal, and adds the range back. Only the removed range may stop
matching.

### datasets-cidr-39-remove-nested

Unix-socket test on a set preloaded with a /8, a /16 inside it and a /24
inside that, plus an unrelated /16, and the same arrangement for IPv6.
Removing the middle range and then the outer one leaves the inner and
the unrelated range matching.

### datasets-cidr-40-clear

Unix-socket test that runs `dataset-clear` on a set with IPv4 and IPv6
entries, twice, and then adds entries again up to the memcap. It also
removes every entry one at a time and adds one back per address family.

### datasets-cidr-41-bad-line

Five tests that load a file with one valid and one invalid line:
`10.0.0.0/33`, `0.0.0.0/0`, a word, an address with a trailing space, and
`10.0.0.0/+8`. Each is started with `-T`, which must exit 1 with an error
that gives the line number and not the text of the line.

### datasets-cidr-42-load-format

Unix-socket test on a load file with Windows line endings, blank lines, a
line of spaces, an entry with host bits set, a duplicate, and addresses
without a prefix length. Lookups check that every entry was loaded, and
adding `10.0.0.0/8` returns `data already in set` because `10.1.2.3/8` is
stored as `10.0.0.0/8`.

### datasets-cidr-43-hashsize-limit

Sets `datasets.limits.single-hashsize` and `total-hashsizes` to 1024. The
rule with a CIDR set loads, and the rule with an `ipv4` set is rejected.
`--engine-analysis`, no pcap, `exit-code: 1`.

### datasets-cidr-44-mapped-ipv4

IPv4 ranges written in IPv6 form, `::ffff:192.168.0.0/112` and
`::ffff:10.0.0.50`, match IPv4 packets. Sid:1 (isset) fires for the
sources 192.168.1.5 and 10.0.0.50, and sid:2 (isnotset) for the other
three. Reuses the shared ipv4 pcap.

## Shared pcap relationships

```
input-ipv4.pcap (in datasets-cidr-01-ipv4-isset/)
    used by: 01, 02, 03, 04, 08, 10, 16, 36, 37, 44

input-ipv6.pcap (in datasets-cidr-05-ipv6-isset/)
    used by: 05, 06

input-mixed.pcap (in datasets-cidr-07-mixed/)
    used by: 07 only

input-boundary.pcap (in datasets-cidr-09-boundary/)
    used by: 09 only
```

Tests 11, 12, 13, 14, 20, 21, 25, 29, 30, 31, 32, 33, 34 and 43 do not use
a pcap; they run `--engine-analysis` and grep the log. The tests in 41 run
with `-T`. Tests 28, 35, 38, 39, 40 and 42 use `--unix-socket` mode with
no pcap.

Test 27 reuses `../../lua/lua-transform-01/test.pcap` from a
different test group to mirror the assertions of
`tests/lua/lua-transform-09`.
