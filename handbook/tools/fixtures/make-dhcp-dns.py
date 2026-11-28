#!/usr/bin/env python3
"""Writes the prepared example routers for the vbsd-dhcp and vbsd-dns captures:
dhcp/      Kea set up for vbsd-dhcp (subnets in subnets.json); devices' reservation files inside it
dhcp-new/  the same Kea config with the subnets still written inside it (the setup is offered)
dns/       the resolver with a vbsd-dns file
dns-new/   the resolver with nothing written by vbsd-dns yet
All names and addresses are made up (documentation ranges)."""
import os

here = os.path.dirname(os.path.abspath(__file__))
IFCONFIG = """igb0: flags=8863<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
\tether 00:25:90:aa:bb:01
\tinet 203.0.113.2 netmask 0xffffff00 broadcast 203.0.113.255
\tstatus: active
igb1: flags=8863<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
\tether 00:25:90:aa:bb:02
\tinet 192.0.2.1 netmask 0xffffff00 broadcast 192.0.2.255
\tinet6 fe80::225:90ff:feaa:bb02%igb1 prefixlen 64 scopeid 0x2
\tinet6 2001:db8:1::1 prefixlen 64
\tstatus: active
igb1.20: flags=8863<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
\tether 00:25:90:aa:bb:02
\tinet 198.51.100.1 netmask 0xffffff00 broadcast 198.51.100.255
\tvlan: 20 vlanproto: 802.1q vlanpcp: 0 parent interface: igb1
\tstatus: active
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> metric 0 mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1 prefixlen 128
"""
KEA = "/usr/local/etc/kea/kea-dhcp4.conf"
DIR = "/usr/local/etc/kea"
def block(path, text):
    return f"@@ file {len(text.encode())} {path}\n{text}\n"
def put(d, name, text):
    os.makedirs(f"{here}/{d}", exist_ok=True)
    open(f"{here}/{d}/{name}", "w").write(text)

# ---- Kea
RES1 = '''[
  { "hw-address": "aa:bb:cc:01:00:20", "ip-address": "192.0.2.20", "hostname": "printer" },
  { "hw-address": "aa:bb:cc:01:00:30", "ip-address": "192.0.2.30", "hostname": "nas" },
  { "hw-address": "aa:bb:cc:01:00:60", "ip-address": "192.0.2.110", "hostname": "projector" }
]
'''
RES20 = '''[
  { "hw-address": "aa:bb:cc:02:00:40", "ip-address": "198.51.100.40", "hostname": "thermostat" }
]
'''
def main(subnets):
    return f'''// my router
{{ "Dhcp4": {{
  "interfaces-config": {{ "interfaces": [ "igb1" ] }},
  "lease-database": {{ "type": "memfile", "persist": true, "name": "/var/db/kea/kea-leases4.csv" }},
  "valid-lifetime": 3600,
  "subnet4": {subnets}
}} }}
'''
MARK = "// vbsd-dhcp: written by vbsd-dhcp; to leave it, press E (eject) in the program"
SUBNETS = f'''{MARK}
[
    {{
        "id": 1,
        "subnet": "192.0.2.0/24",
        "valid-lifetime": 7200,
        "pools": [
            {{ "pool": "192.0.2.100 - 192.0.2.199" }}
        ],
        "option-data": [
            {{ "name": "routers", "data": "192.0.2.1" }},
            {{ "name": "domain-name-servers", "data": "192.0.2.1" }},
            {{ "name": "domain-name", "data": "home.example" }}
        ],
        "reservations": <?include "{DIR}/reservations-1.json"?>
    }},
    {{
        "id": 20,
        "subnet": "198.51.100.0/24",
        "pools": [
            {{ "pool": "198.51.100.100 - 198.51.100.199" }}
        ],
        "option-data": [
            {{ "name": "routers", "data": "198.51.100.1" }}
        ],
        "reservations": <?include "{DIR}/reservations-20.json"?>
    }}
]
'''
INLINE = '''[
    { "id": 1, "subnet": "192.0.2.0/24",
      "pools": [ { "pool": "192.0.2.100 - 192.0.2.199" } ],
      "option-data": [ { "name": "routers", "data": "192.0.2.1" }, { "name": "domain-name-servers", "data": "192.0.2.1" } ],
      "reservations": [ { "hw-address": "aa:bb:cc:01:00:20", "ip-address": "192.0.2.20", "hostname": "printer" } ] },
    { "id": 20, "subnet": "198.51.100.0/24",
      "pools": [ { "pool": "198.51.100.100 - 198.51.100.199" } ],
      "option-data": [ { "name": "routers", "data": "198.51.100.1" }, { "name": "domain-name-servers", "data": "198.51.100.1" } ] }
]'''
LEASES = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n" + "".join(
    f"{a},{m},,3600,9999999999,{s},0,0,{h},0,,0\n" for a, m, s, h in [
        ("192.0.2.101", "aa:bb:cc:01:00:51", 1, "alices-laptop"),
        ("192.0.2.102", "aa:bb:cc:01:00:52", 1, "pixel-7"),
        ("192.0.2.103", "aa:bb:cc:01:00:53", 1, "living-room-tv"),
        ("198.51.100.101", "aa:bb:cc:02:00:61", 20, "camera-front"),
    ])
inc = f'<?include "{DIR}/subnets.json"?>'
put("dhcp", "show-kea-conf", block(KEA, main(inc)) + block(f"{DIR}/subnets.json", SUBNETS) + block(f"{DIR}/reservations-1.json", RES1) + block(f"{DIR}/reservations-20.json", RES20))
put("dhcp-new", "show-kea-conf", block(KEA, main(INLINE)))
for d in ("dhcp", "dhcp-new"):
    put(d, "leases", LEASES)
    put(d, "show-ifconfig", IFCONFIG)
    put(d, "session", "192.0.2.77 50000 192.0.2.1 22\n")

# ---- Unbound
CONF = '''# vbsd-dns: written by vbsd-dns; edit it with the tool (or remove this file to leave)
server:
\tinterface: 192.0.2.1
\tinterface: 198.51.100.1
\taccess-control: 192.0.2.0/24 allow
\taccess-control: 198.51.100.0/24 allow
\taccess-control: 2001:db8:1::/64 allow
\tlocal-zone: "home.example." transparent
\tlocal-zone: "ads.example." always_nxdomain
\tlocal-zone: "tracker.example." always_nxdomain
\tlocal-data: "nas.home.example. IN A 192.0.2.30"
\tlocal-data-ptr: "192.0.2.30 nas.home.example."
\tlocal-data: "printer.home.example. IN A 192.0.2.20"
\tlocal-data: "nas6.home.example. IN AAAA 2001:db8:1::30"
\tlocal-data: "files.home.example. IN CNAME nas.home.example."
forward-zone:
\tname: "corp.example."
\tforward-addr: 192.0.2.53
'''
STATUS = """== status
version: 1.25.1
verbosity: 1
threads: 1
modules: 2 [ validator iterator ]
uptime: 93784 seconds
unbound (pid 1105) is running...
== stats
total.num.queries=18423
total.num.cachehits=12290
total.num.cachemiss=6133
time.up=93784.51
"""
def system(files):
    return "== forward.conf\n# Generated by resolvconf\n\nforward-zone:\n\tname: \".\"\n\tforward-addr: 203.0.113.53\n\n== other files\n" + "".join(f + "\n" for f in files)
put("dns", "show-conf", CONF)
put("dns", "show-system", system(["vbsd-dns.conf"]))
put("dns-new", "show-conf", "")
put("dns-new", "show-system", system([]))
for d in ("dns", "dns-new"):
    put(d, "status", STATUS)
    put(d, "show-ifconfig", IFCONFIG)
    put(d, "session", "192.0.2.77 50000 192.0.2.1 22\n")
