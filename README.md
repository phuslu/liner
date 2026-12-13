Everything That Has A Beginning Has An End.

### macOS TUN routing

For a default route, liner keeps two `/1` routes on utun and uses a scoped
default for sockets bound to the physical interface. This preserves more
specific LAN routes even before a neighbor enters the ARP cache.

Avoid configuring a negative prefix identical to a manually maintained
static gateway route on a physical interface. On a network change, liner
may replace that route as a previous bypass entry.
