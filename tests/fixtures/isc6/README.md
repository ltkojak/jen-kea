# dhcpd6.conf fixtures (Q285)

Three `dhcpd6.conf` files for the IPv6 importer (`jen/services/isc_dhcp6_import.py`), written from ISC's own
documentation: the sample ISC ships as `doc/examples/dhcpd-dhcpv6.conf`, and the DHCPv6 statements of `dhcpd.conf(5)`
and `dhcp-eval(5)`. Every address is a documentation prefix (RFC 3849). None is a file of a real site.

| File | What it holds |
|---|---|
| `dhcpd6-basic.conf` | global lifetimes, T1 and T2, global options, two `subnet6` with `range6` (two addresses, a prefix, and `temporary`), a `prefix6` that is not one block, hosts by `host-identifier option dhcp6.client-id` with `fixed-address6` and `fixed-prefix6` |
| `dhcpd6-classes.conf` | a `shared-network`, classes by `match if` on `option dhcp6.client-id` (and one on an option Jen does not read), `pool6` with `allow` and `deny members of`, a guarded `prefix6`, a host by `hardware ethernet`, a `group`, an option space, `option dhcp6.rapid-commit`, a host in no subnet |
| `dhcpd6-stateless.conf` | a `subnet6` with no pool (stateless DHCPv6), prefix delegation ranges, NIS and unicast options |

## Checked with a real dhcpd

Each file was given to ISC dhcpd itself on the Linux test machine, 2026-12-25:

    dhcpd -6 -t -cf <file>        isc-dhcpd-4.4.3-P1 (Ubuntu 24.04 package isc-dhcp-server 4.4.3-P1-4ubuntu2)

| File | Result |
|---|---|
| `dhcpd6-basic.conf` | exit 0 |
| `dhcpd6-classes.conf` | exit 0 |
| `dhcpd6-stateless.conf` | exit 0 |

The only output beside the banner was dhcpd's own "Host declarations are global" warning, for the host written inside
a `subnet6`. The check changed one file: a first draft matched on `option dhcp6.vendor-class`, then on
`option dhcp6.user-class`, and dhcpd 4.4.3 names neither in its `dhcp6` space ("no option named ... in space dhcp6").
The package was installed with both of its units masked first, and the daemon was never started: `-t` reads the file
and exits.

## What Jen makes of each, checked with a real kea-dhcp6

The candidate `dhcp6_import.to_kea6` makes from each file (and from the synthetic Windows export,
`../windows-dhcp-export-ipv6-synthetic.xml`), with its reservations in the subnets, as
`tests/kea_compat/import6_cases.py::candidate` builds it on a base of `interfaces: []` and a memfile lease database
that is not persisted, was given to `kea-dhcp6 -t` of three releases on the same machine the same day (each inside
`systemd-nspawn --private-network --read-only`; a `-t` starts no daemon):

| Candidate | 3.0.5 | 3.2.1 | 3.3.4 |
|---|---|---|---|
| `dhcpd6-basic` | accepted | accepted | accepted |
| `dhcpd6-classes` | accepted | accepted | accepted |
| `dhcpd6-stateless` | accepted | accepted | accepted |
| `windows-ipv6-synthetic` | accepted | accepted | accepted |
| control: `dhcpd6-basic` with a pool outside its subnet | refused | refused | refused |

`tests/kea_compat/test_q285_import6.py` asks the same of the running daemons of the Kea compatibility workflow
(`config-test` on the daemon's own configuration).

## ISC's own sample (Q286, row JR)

`isc-dhcpd-dhcpv6.conf` IS the sample ISC DHCP ships as `doc/examples/dhcpd-dhcpv6.conf` (the file Red Hat and Fedora package as
`dhcpd6.conf.example`), unchanged; ISC DHCP is distributed under the Mozilla Public License 2.0. The three files above were written
from it with its overlapping pair changed, so none of them could show what JR found. It is here as ISC wrote it, and
`dhcpd -6 -t` (4.4.3-P1) takes it.

Its first subnet's `range6` lies inside its `prefix6` range. The candidate Jen makes of it, and each overlap shape, given to
`kea-dhcp6 -t` on 2026-12-26, the same three releases:

| Candidate | 3.0.5 | 3.2.1 | 3.3.4 |
|---|---|---|---|
| the sample, every subnet ticked | refused (a pool of type IA_PD overlaps) | refused | refused |
| the sample, its first subnet unticked | accepted | accepted | accepted |
| address pool inside the delegated prefix, prefix inside the pool, partial overlap | refused | refused | refused |
| pool that ends where the prefix begins, pools apart | accepted | accepted | accepted |
| a delegated prefix over ANOTHER subnet's pool, prefix or delegated prefix | accepted | accepted | accepted |

So Jen compares the address pools of a subnet with its delegated-prefix pools (`dhcp6_import.pool_clash`) and names that subnet.

The same day: a candidate from a `dhcpd6.conf` with escaped DUID, class matches, option texts and renamed classes, with and without
`"allocator": "random"`, was accepted by `kea-dhcp6 -t` of all three; a `dhcpd.conf` whose class matches became hex comparisons
was accepted by `kea-dhcp4 -t` of all three (3.3.4 with the guard written as `client-classes`, see below); `dhcpd -t` takes both
source files. A character above U+00FF in an option's text is refused by all three ("Unsupported unicode escape") and the hex of
the same bytes is accepted.
