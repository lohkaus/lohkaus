Synthetic internet exposure data for the demo load balancer config `../loadbalancers/netscaler_ns.conf`.
Addresses and names are made up. Import order does not matter:

* `internetdb.json` - Shodan InternetDB responses for the public addresses;
* `scan.ndjson` - `scripts/exposure_scan.py` output (HTTP/HTTPS without a host name);
* `dnsdumpster_example.com.json` - DNSDumpster API response for example.com;
* `nat.csv` - one explicit NAT entry (94.237.10.12 has the same names as two VIPs, so it can't be inferred).
