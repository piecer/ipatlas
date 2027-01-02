# 주소 이력과 소형 CSV 초기 이관

## 합성 원장 읽기 전용 대조

한 VRF의 비식별 CSV를 **DB 없이** 점검하려면 [R1 비식별 원장 CSV 사전 점검](../docs/R1-Read-Pilot.md#비식별-원장-csv-사전-점검)을 사용한다. 별도로 추출한 참조본이 있으면 [두 스냅샷 대조](../docs/R1-Read-Pilot.md#두-비식별-스냅샷-대조)로 파일 간 차이도 확인한다. 실제 원장에 접속하지 않는다.

`python -m importers.reconcile`은 여러 CSV를 한 묶음으로 읽고, 지정한 시각과 대역 안에서 **입력에만 있는 주소와 원장에만 있는 주소를 양방향으로** 찾는다. 합성 자료 전용이다. 아래의 단일 파일 이관 도구와 달리 기존 DB 접속 정보나 `--apply`를 받지 않는다.

저장소 루트에서 Python 3.11 이상과 `requirements-test.txt`의 의존성을 사용한다. 대조에는 로컬 Docker, `ops.local`에 고정된 PostgreSQL 17 이미지와 `psql`이 필요하다. 매번 외부 포트를 열지 않는 임시 DB에 기본 마이그레이션(026 포함)과 `ops.seed`의 합성 기준 원장을 준비한다. 그 뒤 별도 연결에서 `REPEATABLE READ, READ ONLY`로 한 번에 비교한다. 입력을 저장하거나 원장·감사·outbox·격리 테이블을 바꾸지 않는다.

예를 들어 `one.csv`와 `two.csv`의 첫 줄을 각각 `vrf,ip,allocation,department_code`로 하고, 둘째 줄에 각각 `core,10.10.10.2,ASSIGNED,SEC`와 `lab,10.10.10.2,FREE,`를 넣는다. IP가 같아도 VRF가 다르므로 두 행 모두 `unchanged`다.

```bash
python -m importers.reconcile --manifest-only --as-of 2024-01-01T00:00:00Z \
  --scope core=10.10.10.2/32 --scope lab=10.10.10.2/32 one.csv two.csv
# 위 출력의 batch_sha256을 BATCH에 지정한 뒤 실행한다.
python -m importers.reconcile --expect-batch "${BATCH:?}" --as-of 2024-01-01T00:00:00Z \
  --scope core=10.10.10.2/32 --scope lab=10.10.10.2/32 one.csv two.csv
```

- 입력은 일반 파일 1~16개다. 각 파일에 동일한 4열 헤더와 데이터 1행 이상이 필요하다. UTF-8, 물리적 한 줄당 한 레코드(줄 끝 포함 512바이트 이하), 헤더 제외 **전체 합계 10,000행 이하**다. 한 파일이라도 구조가 잘못되면 전체를 거절한다. 시각은 UTC `YYYY-MM-DDTHH:MM:SS[.ffffff]Z`다.
- `--scope VRF=CIDR`로 조회할 범위를 1~32개 지정한다. 관리망 크기와 관계없이 그 안에서 서로 겹치지 않는 IPv4 CIDR을 선택한다. 합성 비교 1회에 한해 각 구간은 `/16`~`/32`이며, VRF별 주소 수의 합은 최대 65,536개다. 선택한 VRF의 관리망 또는 당시 정책을 확인하지 못하거나 선택 범위가 관리망을 벗어나면 대조하지 않는다. CSV에서 조회 범위를 추론하지 않는다.
- `--manifest-only`는 DB 없이 입력 구조와 범위 문법만 검사한다. `batch_sha256`은 **순서대로 읽은 파일별 원본 바이트의 해시·행 수·순번, 정렬한 범위, 정규화한 시각**을 묶은 값이다. 경로명은 포함하지 않는다. 중단 시 같은 순서로 모든 파일을 다시 주고 `--expect-batch`로 일치 여부를 확인한다. 불일치 시 DB 준비 전에 거절한다. 행 중간부터 재개하는 증분 커서가 아니며, 원장을 소급 정정하면 같은 입력도 다음 대조 결과가 달라질 수 있다.
- `rows = accepted + quarantined`, `accepted = new + unchanged + changed`다. 판정 대상은 `(VRF, IP)`의 그 시각 할당 상태와 **개별 지정 부서**다. 상속 부서를 개별 지정으로 간주하지 않는다. `change_reasons`는 상태·부서·양쪽 변경 후보를 구분한다. 입력에 없는 시작일이나 목적, 관측 상태를 비교하지 않는다.
- 파일 안팎의 같은 키는 잘못된 할당 행까지 포함해 모두 격리한다. 선택하지 않은 VRF·대역은 `OUT_OF_SCOPE`, 선택한 VRF의 관리망 밖은 `OUTSIDE_MANAGEMENT`다. 부서 이력 누락이나 불완전한 편입·폐기 이력을 신규나 `FREE`로 간주하지 않는다. 할당 칸의 `DELETE`는 삭제 요청으로 반영하지 않고 검토 대상으로 격리한다.
- `ledger_rows`는 `unchanged + changed`에 입력이 없어 대조하지 못한 정상 키(`ledger_only`), 입력이 없고 이력이 불완전한 키(`ledger_incomplete`), 입력이 격리된 키(`ledger_quarantined`)를 더한 값이다. 모두 원장의 고유 키 기준이다. 누락만으로 삭제하거나 반납하지 않는다.
- `issues`는 파일 순번·원본 줄 번호·사유, `ledger_examples`는 미입력 VRF·IP·사유를 각각 앞에서 32건까지 표시한다. 나머지는 `issues_more`, `ledger_more`로 집계한다. 종료 코드는 `0` 선택 범위 일치(`MATCH`) 또는 목록 생성 성공, `1` 차이·격리·미입력 확인 필요(`REVIEW`), `2` 입력·범위·배치 오류, `3` DB·대조 실패다. 일치는 운영 이관이나 반납 승인이 아니다.

## 단일 파일 초기 이관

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
