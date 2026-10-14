The CSV files are snapshots of the complete IANA IPv4/IPv6 special-purpose
registries, fetched 2026-10-14; both registries report revision 2025-10-09.

- https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv
- https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv

Refresh the snapshots and `special4`/`special6` together when registry entries
change. The regression verifies full-prefix coverage for every entry, including
nested allocations, globally reachable services and deprecated entries. These
tests use the checked-in snapshots and perform no network requests.
