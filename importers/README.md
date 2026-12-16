# 주소 이력과 소형 CSV 초기 이관

합성 자료를 넣는 **폐기 가능한 PostgreSQL 16 이상 전용 DB**에서 실행한다. `PGHOST`, `PGUSER`, `PGDATABASE`로 접속 대상을 먼저 확인한다. `db/001_init.sql`, `commands/002_assign.sql` 적용 후 `psql -X -v ON_ERROR_STOP=1 -f db/003_history.sql`을 한 번 실행한다. Python 3.11 이상과 `requirements-test.txt`의 psycopg 3이 필요하다.

## 시점 원장

`ipam.ledger_at(vrf, cidr, 시각)`은 IPv4 범위 안의 등록된 주소를 반환한다. 주소 편입·폐기, 조직명·상위 조직, VRF 정책은 각각 `address_lifecycle`, `department_history`, `policy_history`에 **명시적으로** 기록한다. 구간은 `[valid_from, valid_to)`이고 종료가 NULL이면 무기한이다. 동일 키의 중첩은 금지한다. `recorded_at`은 입력 시각이다. 소급 정정은 기존 유효 구간을 닫고 새 행을 추가한다. 과거 당시의 인지 상태까지 복원하는 이중 시간 모델은 아니다.

- 관리 부서는 유효한 최장 대역, 화면 담당은 개별 지정 우선, 사용 부서는 `ASSIGNED`일 때만 담당 부서다. 미지정은 정상 값이다.
- 편입 이력, 해당 VRF 정책 또는 필요한 관리·개별 부서의 당시 이름이 없으면 `history_complete=false`다. 현재 조직명으로 채우지 않는다. 조회·집계에는 완전한 행만 포함한다. `address_version`은 과거 버전이 아니라 현재 변경 충돌 검사용이다.
- 기존 주소에 이력을 자동 생성하지 않는다. 폐기한 주소의 `allocation`은 `FREE`가 아니다. CSV 도구는 기존 주소의 이력을 추정하거나 덮어쓰지 않는다.

## 예제

빈 시험 원장에 아래 기준 정보를 먼저 등록한다. 대역 위임은 선택 사항이다.

```sql
INSERT INTO ipam.vrf VALUES ('csv-demo');
INSERT INTO ipam.policy_history(vrf, version, valid_from)
VALUES ('csv-demo', 1, '2024-01-01T00:00:00Z');
INSERT INTO ipam.department VALUES ('CSV-OPS', '운영팀');
INSERT INTO ipam.department_history(code, name, valid_from)
VALUES ('CSV-OPS', '운영팀', '2024-01-01T00:00:00Z');
```

저장소 루트에서 같은 입력과 기준 시각을 사용한다. `--dry-run`은 생략해도 기본값이다.

```bash
snapshot() {
  printf '%s\n' 'vrf,ip,allocation,department_code' \
    'csv-demo,10.3.4.5,ASSIGNED,CSV-OPS' 'csv-demo,10.3.4.6,FREE,'
}
snapshot | python -m importers.ledger --as-of 2024-01-01T00:00:00Z --dry-run
snapshot | IPAM_DISPOSABLE=yes python -m importers.ledger --as-of 2024-01-01T00:00:00Z --apply
snapshot | python -m importers.ledger --as-of 2024-01-01T00:00:00Z
IPAM_DISPOSABLE=yes python -m unittest -v tests.test_ledger tests.test_ledger_import
```

첫 미리보기는 `would_insert=2`, 최초 반영은 `inserted=2`, 재검사는 `unchanged=2`, `differences=0`이어야 한다. 실제 CSV 파일은 파이프 대신 `< snapshot.csv`로 전달한다.

## 검증과 대조

- `benchmark/generate.py`와 같은 4열 헤더 순서다. UTF-8, 한 줄 한 레코드, 줄 끝 포함 줄당 512바이트, 헤더 제외 1~10,000행이다. 잘못된 인코딩·헤더·열 수·닫히지 않은 따옴표·크기 초과는 파일 전체를 거절한다. `--as-of`는 UTC `YYYY-MM-DDTHH:MM:SS[.ffffff]Z`다.
- VRF와 부서 코드는 `[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}`이다. IP는 마스크 없는 표준 IPv4다. `ASSIGNED`, `RESERVED`는 개별 부서가 필수다. `FREE`, `BLOCKED`의 부서 칸은 비운다. 이관 기준 시각부터 주소와 비어 있지 않은 할당을 종료일 없이 등록한다. `FREE`는 할당 행을 만들지 않는다.
- VRF 누락·미등록, 정책 이력 누락, 부서 불명, 잘못된 값, 동일 `(vrf, ip)`의 **모든 중복 행**을 격리한다. 기존 편입·할당 구간과 맞지 않거나 후속 할당이 있으면 `CONFLICT`로 격리한다. 다른 VRF의 동일 IP는 별개다.
- JSON 결과에서 `rows = accepted + quarantined`다. `reconciliation`은 허용된 입력 키만 대상으로 VRF·상태·개별 부서별 `source`와 `ledger`를 대조한다. `differences`는 허용된 입력 중 원장에 없는 건수다. 격리 사유와 건수는 별도 확인한다. 원천에 없는 기존 주소를 삭제하거나 전수 대조하지 않는다.
- 미리보기는 쓰지 않는다. 반영은 관련 원장 테이블의 쓰기를 막고 다시 검증한다. 신규 주소(버전 1), 이력, 감사, outbox 및 `import_quarantine`을 한 트랜잭션으로 저장한다. `ledger_at` 대조에 실패하면 전체를 롤백한다. 격리에는 원문 대신 SHA-256·기준 시각·줄 번호·사유를 기록하며 같은 오류를 중복 저장하지 않는다. 오프라인 시험 이관 전용이며 운영 중 증분 반영 도구가 아니다.
- CLI 종료 코드: `0` 정상, `1` 격리 있음(**반영 모드에서는 정상 행을 커밋**), `2` 인자·파일 오류, `3` DB·대조 오류. 연결 장애가 나면 같은 기준 시각으로 미리보기를 다시 실행해 반영 여부를 확인한다.
