# PostgreSQL 주소 원장

PostgreSQL 16 이상을 대상으로 한 초기 스키마다. `btree_gist` 확장을 설치할 수 있는 **비어 있는 전용 테스트 DB**에서 시작한다. 프로젝트 최상위에서 `IPAM_TEST_DSN`을 해당 DB의 접속 문자열로 설정한 뒤 실행한다.

```bash
psql -X -v ON_ERROR_STOP=1 "${IPAM_TEST_DSN:?}" -f db/001_init.sql
psql -X -v ON_ERROR_STOP=1 "${IPAM_TEST_DSN:?}" -f db/smoke.sql
```

초기 마이그레이션은 한 번만 적용한다. 검증 스크립트는 오류 없이 `ROLLBACK`으로 끝나면 통과다. 테스트 행은 남지 않지만 ID 시퀀스는 증가한다. 중복 주소, IPv4 호스트 마스크, IPv6 거부, 구간 충돌, 종료 경계, 부서 상속과 개별 예외, VRF 격리, 늦은 관측값, 범위 조회를 확인한다.

## 읽기와 쓰기 계약

| 객체 | 역할과 주의점 |
|---|---|
| `vrf`, `department` | 조직 이름은 바뀌어도 코드는 재사용하지 않는다. VRF는 라우터마다 중복될 수 있는 표시 이름을 피하고 전사 고유 코드를 사용한다. |
| `address` | 관리 범위 내 IPv4 호스트를 미리 등록한다. 외부 키는 `(vrf, ip)`, 내부 조인 키는 `id`다. 행이 없으면 관리 대상 밖이다. 자동으로 미할당 처리하지 않는다. |
| `prefix` | 같은 VRF 내 가장 긴 활성 CIDR이 관리 부서를 결정한다. 동일 CIDR의 이중 소유는 배제 제약으로 막는다. |
| `allocation` | `ASSIGNED`, `RESERVED`, `BLOCKED` 기간을 저장한다. 활성 행이 없는 관리 주소만 `FREE`다. 기간은 시작 포함, 종료 제외이며 `valid_to IS NULL`은 무기한이다. `department_code`가 있으면 이 기간 동안 대역 부서보다 우선한다. |
| `current_address` | SQL 문 시작 시각의 상태를 읽는다. `prefix_code`는 관리 부서, `override_code`는 개별 지정 부서, `department_code`는 두 값 중 개별 지정 우선이다. 둘 다 없으면 NULL이다. `FREE`에 상속된 부서는 관리 책임만 나타낸다. |
| `last_observation` | 원천별 최신 관측 시각을 저장한다. `last_seen_at`은 모든 원천 중 가장 최근 시각이다. 관측 기간과 수집 신뢰도를 별도로 확인해 `SEEN`, `QUIET`, `UNKNOWN`을 산출한다. |
| `audit`, `outbox` | 주소의 버전별 변경 전후 JSON과 발행 대기 항목이다. 발행자는 커밋한 행만 읽고, 소비자는 `audit_id`로 중복 처리한다. |

개별 주소 변경은 한 트랜잭션에서 주소 행을 잠그고 요청 버전을 대조한다. 단일 변경 시각으로 이전 기간을 닫고 필요한 새 구간을 연 뒤 버전 증가, 감사 및 발행 대기 행 추가를 함께 커밋한다. 원장 직접 쓰기 권한을 업무 계정에 주지 않는다. 테이블 제약만으로 감사 행 생성을 강제하지 않으므로 서비스의 쓰기 경로와 DB 권한을 함께 검증한다.

### 주소 하나와 /24 범위

```sql
SELECT * FROM ipam.current_address WHERE vrf='b000' AND ip='10.1.2.3';

SELECT * FROM ipam.current_address
WHERE vrf='b000'
  AND ip BETWEEN host(network('10.1.2.0/24'::inet))::inet
             AND host(broadcast('10.1.2.0/24'::inet))::inet
ORDER BY ip;
```

경계값을 호스트 마스크로 통일한다. `UNIQUE (vrf, ip)`의 B-tree 범위 검색이 가능한 형태다. 최신 뷰에는 각 행별 대역 검색과 관측 집계가 있으므로 전체 2천만 건 대시보드에는 변경분으로 갱신하는 별도 집계를 사용한다.

### 과거 시점의 부서 조회

주소가 당시 관리 대상이었고 해당 시점의 이력을 전부 이관한 경우에만 다음 결과를 해석한다. 시점 이전 주소 편입 기록이나 이력이 불완전한 경우에는 판정을 유보한다.

```sql
WITH q AS (
  SELECT 'b000'::text AS vrf, '10.1.2.3'::inet AS ip,
         '2026-12-01T00:00:00Z'::timestamptz AS ts
)
SELECT a.vrf, a.ip, coalesce(l.state, 'FREE') AS allocation,
       p.department_code AS prefix_code, l.department_code AS override_code,
       coalesce(l.department_code, p.department_code) AS department_code
FROM q JOIN ipam.address a ON (a.vrf, a.ip) = (q.vrf, q.ip)
LEFT JOIN ipam.allocation l ON l.address_id=a.id
  AND tstzrange(l.valid_from, l.valid_to, '[)') @> q.ts
LEFT JOIN LATERAL (
  SELECT department_code FROM ipam.prefix
  WHERE vrf=a.vrf AND network::inet >>= a.ip
    AND tstzrange(valid_from, valid_to, '[)') @> q.ts
  ORDER BY masklen(network) DESC LIMIT 1
) p ON true;
```

### 늦은 이벤트 처리

원천 이벤트 ID 중복, 잘못된 시각, 미래 관측 등은 수집 단계에서 검증한다. 아래 SQL을 매개변수화하여 실행한다. 같은 주소와 원천에서 더 오래된 이벤트가 뒤늦게 와도 최근 시각은 유지된다.

```sql
INSERT INTO ipam.last_observation (address_id, source, seen_at)
VALUES ($1, $2, $3)
ON CONFLICT (address_id, source) DO UPDATE SET seen_at = EXCLUDED.seen_at
WHERE EXCLUDED.seen_at > ipam.last_observation.seen_at;
```

## 후속 개발 경계

- **원장** — 주소 등록·폐기 유효기간, 조직 코드 변경 이력, 대역 변경 감사·이벤트를 추가한다. 대역 개편은 해당 주소들의 할당 버전을 올리지 않으므로 개별 변경 시 유효 부서까지 검증하려면 대역 버전도 대조한다.
- **관측** — 원천별 이벤트 ID, 수집 범위와 장애 이력, 과거 판정 재현용 이력을 별도 저장한다. 원천별 최신 시각만으로 과거 활동을 복구할 수 없다.
- **집계** — 건별 변경과 대역 변경, 예약 만료와 관측 만료를 반영한다. 상위·하위 대역이 겹치면 각 주소를 한 번만 센다. 원장과 주기적으로 대조한다.
- **운영** — 임시 DB의 이관본에서 쓰기 경합, 백업 복원, 권한·감사 무결성, 페일오버, 이력 누적 후 인덱스 비용을 검증한다. 운영 중 스키마 변경은 별도의 증분 마이그레이션으로 배포한다.

### 지도 조회 최적화

`db/map.sql`은 요청한 /24에 겹치는 대역을 한 번만 모은 후 주소별 최장 일치를 계산한다. psycopg에서 매개변수 순서는 VRF와 정규화된 IPv4Network 객체다. 할당·관측 필드는 현재 뷰와 같은 순서로 반환한다. 실제 운영 어댑터에서 권한 필터와 대역 유효성 검증을 먼저 적용한다. 관리 범위에 포함된 주소만 반환하므로 부분 대역에서 주소가 256개보다 적을 수 있다. `scale/check_map.py`와 `scale/compare.py`가 각각 작은 반례와 대량 데이터에서 기준 뷰와의 일치 여부를 검사한다.
