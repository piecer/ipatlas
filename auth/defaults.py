"""One bootstrap policy for the disposable seed and its offline compatibility checks."""
from . import ADMIN_GROUP, INVENTORY, Grant, Group, Principal, ancestors

GROUPS = (
    Group(ADMIN_GROUP, '권한 관리 전용'),
    Group('operations', '네트워크 운영'),
    Group('managers', '대역 관리', 'operations'),
    Group('approvers', '승인 담당', 'operations'),
    Group('auditors', '감사 담당'),
    Group('security-team', '보안팀'),
    Group('analysts', 'SOC 분석'),
    Group('observers', '랩 열람'),
)
USERS = (
    ('access', '권한 관리자', ADMIN_GROUP),
    ('manager', '대역 관리자', 'managers'),
    ('approver', '승인자', 'approvers'),
    ('auditor', '감사자', 'auditors'),
    ('security', '보안팀', 'security-team'),
    ('soc', 'SOC 분석가', 'analysts'),
    ('viewer', '열람자', 'observers'),
)


def grants(vrfs):
    groups = {g.id: g.name for g in GROUPS}
    for vrf in vrfs:
        for group, extra in [('operations', {'history'}), ('managers', {'request', 'approve', 'export'}),
                             ('approvers', {'approve'}), ('auditors', {'audit'})]:
            yield Grant(group, groups[group], vrf, INVENTORY, None, frozenset({'read', *extra}))
        if vrf == 'core':
            yield Grant('security-team', groups['security-team'], vrf, '10.10.10.0/24', 'SEC',
                        frozenset({'read', 'history'}))
            yield Grant('analysts', groups['analysts'], vrf, INVENTORY, None, frozenset({'read', 'history'}))
        if vrf == 'lab':
            yield Grant('observers', groups['observers'], vrf, '10.10.10.128/25', None, frozenset({'read'}))


def reference(subject, integrated):
    groups = {g.id: g for g in GROUPS}
    for user, name, gid in USERS:
        if subject == user:
            sources = ancestors(groups, [gid])
            vrfs = ('core', 'lab', 'edge', 'dr') if integrated else ('core', 'lab')
            rights = tuple(g for g in grants(vrfs) if g.group_id in sources)
            return Principal(user, name, (groups[gid],), rights, 1,
                             tuple((v, INVENTORY) for v in sorted({g.vrf for g in rights})))
    return None
