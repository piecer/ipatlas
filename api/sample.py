"""Deterministic, synthetic fixtures. No traffic or access to live inventory."""
from collections import Counter
from datetime import datetime, timedelta
from ipaddress import IPv4Network
from observation import evaluate

AS_OF = "2026-12-15T23:00:00Z"
NETWORK = IPv4Network("10.10.10.0/24")
PREFIXES = {
    "core": {"10.0.0.0/8": "망운영팀", "10.10.10.0/24": "IDC운영팀",
             "10.10.10.128/25": "기업망팀"},
    "lab": {"10.10.10.0/25": "플랫폼개발팀", "10.10.10.128/26": "인프라검증팀"},
}
VRFS = tuple(PREFIXES)


def resolve(vrf, address, override):
    if override:
        return override, "override"
    matches = [IPv4Network(cidr) for cidr in PREFIXES[vrf] if address in IPv4Network(cidr)]
    if not matches:
        return None, None
    cidr = str(max(matches, key=lambda net: net.prefixlen))
    return PREFIXES[vrf][cidr], cidr


def row(vrf, address):
    n = int(address) & 255
    ip = str(address)
    seed = (n * 37 + (0 if vrf == 'core' else 13)) % 100
    override = None
    if n in (0, 255):
        allocation, purpose = 'BLOCKED', ('네트워크 주소' if n == 0 else '브로드캐스트')
    elif vrf == "core" and n in (1, 2, 3, 4, 5):
        allocation, purpose, override = {
            1: ('ASSIGNED', '게이트웨이', None),
            2: ('ASSIGNED', '보안 장비', '보안팀'),
            3: ('ASSIGNED', '시험 서버', '개발팀'),
            4: ('FREE', None, None),
            5: ('RESERVED', '증설 예정', None),
        }[n]
    elif seed < (69 if vrf == "core" else 42):
        allocation, purpose = 'ASSIGNED', ('업무 서버' if vrf == "core" else '실험 환경')
    elif seed < (78 if vrf == "core" else 55):
        allocation, purpose = "RESERVED", "증설 예정"
    else:
        allocation, purpose = "FREE", None
    department, origin = resolve(vrf, address, override)
    covered = n not in range(112, 128)
    recent = (allocation == "ASSIGNED" and n % 7 != 0) or (
        allocation == "FREE" and (n % 19 == 0 or n == 4))
    if n == 3 and vrf == 'core':
        recent = False
    events = []
    if recent or allocation == "ASSIGNED":
        age = timedelta(minutes=n * 23 + 1) if recent else timedelta(days=98)
        stamp = datetime.fromisoformat(AS_OF) - age
        events.append(dict(vrf=vrf, ip=ip, source=("IPFIX", "ARP")[n % 2],
                           observed_at=stamp.isoformat(), event_id=f"{vrf}-{n}"))
    obs = evaluate(events, vrf=vrf, ip=ip, as_of=AS_OF, covered=covered)
    return dict(vrf=vrf, ip=ip, allocation=allocation, department=department,
                owner_origin=origin, purpose=purpose, **obs)


def snapshot():
    return {vrf: {str(ip): row(vrf, ip) for ip in NETWORK} for vrf in VRFS}


def summary(items):
    groups = Counter((i["department"], i["allocation"], i["activity"]) for i in items)
    return [dict(department=d, allocation=a, activity=o, count=n)
            for (d, a, o), n in groups.items()]
