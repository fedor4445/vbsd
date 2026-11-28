#!/usr/bin/env python3
"""Writes the prepared example Kea router used by the vbsd-devices captures:
devices/      the setup is done (reservations live in files the tool owns)
devices-new/  reservations still inline in the Kea config (the setup is offered)
All names and addresses are made up (documentation ranges)."""
import os

KEA = "/usr/local/etc/kea/kea-dhcp4.conf"
def kea(res1, res20):
    return f'''{{
  "Dhcp4": {{
    "interfaces-config": {{ "interfaces": [ "igb1", "igb1.20" ] }},
    "lease-database": {{ "type": "memfile", "persist": true, "name": "/var/db/kea/kea-leases4.csv" }},
    "valid-lifetime": 3600,
    "subnet4": [
      {{
        "id": 1, "subnet": "192.0.2.0/24",
        "pools": [ {{ "pool": "192.0.2.100 - 192.0.2.199" }} ],
        "option-data": [ {{ "name": "routers", "data": "192.0.2.1" }}, {{ "name": "domain-name-servers", "data": "192.0.2.1" }} ],
        "reservations": {res1}
      }},
      {{
        "id": 20, "subnet": "198.51.100.0/24",
        "pools": [ {{ "pool": "198.51.100.100 - 198.51.100.199" }} ],
        "option-data": [ {{ "name": "routers", "data": "198.51.100.1" }} ],
        "reservations": {res20}
      }}
    ]
  }}
}}
'''
R1 = [("aa:bb:cc:01:00:20", "192.0.2.20", "printer"), ("aa:bb:cc:01:00:30", "192.0.2.30", "nas"), ("aa:bb:cc:01:00:60", "192.0.2.110", "projector")]
R20 = [("aa:bb:cc:02:00:40", "198.51.100.40", "thermostat")]
DESC = {"aa:bb:cc:01:00:20": "Hall printer", "aa:bb:cc:01:00:30": "File server, cupboard", "aa:bb:cc:02:00:40": "Upstairs hall"}
def arr(rs, indent):
    ctx = lambda m: f', "user-context": {{ "comment": "{DESC[m]}" }}' if m in DESC else ""
    items = ",\n".join(f'{indent}  {{ "hw-address": "{m}", "ip-address": "{a}", "hostname": "{h}"{ctx(m)} }}' for m, a, h in rs)
    return f"[\n{items}\n{indent}]"
LEASES = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n" + "".join(
    f"{a},{m},,3600,9999999999,{s},0,0,{h},0,,0\n" for a, m, s, h in [
        ("192.0.2.20", "aa:bb:cc:01:00:20", 1, "printer"),
        ("192.0.2.30", "aa:bb:cc:01:00:30", 1, "nas"),
        ("192.0.2.110", "aa:bb:cc:01:00:60", 1, "projector"),
        ("192.0.2.101", "aa:bb:cc:01:00:51", 1, "alices-laptop"),
        ("192.0.2.102", "aa:bb:cc:01:00:52", 1, "pixel-7"),
        ("192.0.2.103", "aa:bb:cc:01:00:53", 1, "living-room-tv"),
        ("198.51.100.40", "aa:bb:cc:02:00:40", 20, "thermostat"),
        ("198.51.100.101", "aa:bb:cc:02:00:61", 20, "camera-front"),
    ])
ARP = """? (192.0.2.1) at 00:25:90:aa:bb:02 on igb1 permanent [ethernet]
? (192.0.2.20) at aa:bb:cc:01:00:20 on igb1 expires in 1180 seconds [ethernet]
? (192.0.2.30) at aa:bb:cc:01:00:30 on igb1 expires in 1103 seconds [ethernet]
? (192.0.2.101) at aa:bb:cc:01:00:51 on igb1 expires in 900 seconds [ethernet]
? (192.0.2.102) at aa:bb:cc:01:00:52 on igb1 expires in 1030 seconds [ethernet]
? (192.0.2.103) at aa:bb:cc:01:00:53 on igb1 expires in 600 seconds [ethernet]
? (192.0.2.110) at aa:bb:cc:01:00:60 on igb1 expires in 500 seconds [ethernet]
? (192.0.2.50) at aa:bb:cc:01:00:99 on igb1 expires in 1190 seconds [ethernet]
? (198.51.100.1) at 00:25:90:aa:bb:02 on igb1.20 permanent [ethernet]
? (198.51.100.40) at aa:bb:cc:02:00:40 on igb1.20 expires in 1100 seconds [ethernet]
? (198.51.100.101) at aa:bb:cc:02:00:61 on igb1.20 expires in 800 seconds [ethernet]
"""
def block(path, text):
    return f"@@ file {len(text.encode())} {path}\n{text}\n"
def write(d, files):
    os.makedirs(d, exist_ok=True)
    open(f"{d}/show-kea-conf", "w").write("".join(block(p, t) for p, t in files))
    open(f"{d}/leases", "w").write(LEASES)
    open(f"{d}/show-arp", "w").write(ARP)
    open(f"{d}/session", "w").write("192.0.2.77 50000 192.0.2.1 22\n")
here = os.path.dirname(os.path.abspath(__file__))
inc = lambda n: f'<?include "/usr/local/etc/kea/reservations-{n}.json"?>'
write(f"{here}/devices", [(KEA, kea(inc(1), inc(20))), ("/usr/local/etc/kea/reservations-1.json", arr(R1, "")), ("/usr/local/etc/kea/reservations-20.json", arr(R20, ""))])
write(f"{here}/devices-new", [(KEA, kea(arr(R1, "        "), arr(R20, "        ")))])
