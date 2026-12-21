# 합성 관측 파일 반입

계정 전용 DB는 아래 체험 명령 대신 [운영 관측 반입](../docs/Observation-Intake.md)을 사용한다. `python -m ops.observations`의 `inspect-events`와 `inspect-coverage`로 이벤트와 수집 구간을 각각 읽기 전용으로 검사한다. `events`와 `coverage`에는 각 파일의 검토 결과에 나온 `sha256`을 `--expect-sha256`으로 지정할 수 있다. 전용 DB의 구간 파일은 각 행에 `scope_id`가 추가로 필요하다. 구간 검사에 성공해도 수집이 완전하다는 뜻은 아니다.

PostgreSQL 16+의 **폐기 가능한 전용 DB**와 psycopg 3을 사용한다. 네트워크 장비나 외부 서비스에 연결하는 수집기가 아니다. 운영자가 원본에서 발신 방향·세션·시각을 확인한 양성 근거만 정규화해 넣는다. 이 예제는 할당·조직 이력을 만들지 않는다.

단일 VRF의 읽기 전용 SQLite 원천, 체크포인트, 장애·재생 검사는 [S2 시범 절차](../docs/S2-Pilot.md)를 따른다. 아래는 별도의 JSONL 반입 예제다.

## 재현

저장소 루트에서 `PGHOST`, `PGUSER`, `PGDATABASE`를 지정한다. 001·002·004가 이미 적용됐다면 첫 `psql` 명령을 생략한다. 단독 반입 예제에서는 018과 020으로 주소 판정만 갱신한다. 이미 적용한 SQL과 예제 초기화는 다시 실행하지 않는다.

```sh
export IPAM_DISPOSABLE=yes
psql -X -v ON_ERROR_STOP=1 -f db/001_init.sql -f commands/002_assign.sql -f db/004_observation.sql
psql -X -v ON_ERROR_STOP=1 -f db/018_evidence_replay.sql -f db/020_mixed_replay.sql
psql -X -v ON_ERROR_STOP=1 -f connectors/seed.sql
python -m connectors.ingest --scope example-v4 connectors/events.jsonl
python -m connectors.ingest --scope example-v4 --kind coverage connectors/coverage.jsonl
python -m unittest -v tests.test_ingest
```

파일 두 개를 같은 순서로 다시 반입하면 각각 `duplicate`가 2와 1, `accepted`가 0이다. `accepted`에는 새 이력만 포함한다. 역순 이벤트도 버리지 않는다. 오류 격리가 있으면 CLI가 유효 행과 격리 기록을 함께 커밋한 후 종료 코드 2를 반환한다. 파일·DB 오류는 1, 정상 처리는 0이다. 인자 오류도 2이나 JSON 결과를 출력하지 않는다. Python에서는 `connectors.ingest.ingest_file(db, path, scope_id="example-v4", kind="events")`를 호출한다. READ COMMITTED, 튜플 행 연결을 사용한다. 외부 트랜잭션이 있으면 세이브포인트만 종료하고 최종 커밋은 호출자에게 맡긴다.

```sql
SELECT a.ip, t.at, e.*
FROM ipam.address a
CROSS JOIN (VALUES ('2026-04-01T00:00:00Z'::timestamptz),
                   ('2026-04-01T00:00:00.000001Z'::timestamptz)) t(at)
CROSS JOIN LATERAL ipam.evidence_at(a.id, t.at) e
WHERE a.vrf = 'ingest-demo' ORDER BY a.ip, t.at;
```

`.5`는 720시간 경계에서 `SEEN`, 1µs 뒤에는 `QUIET`이다. 두 경우 모두 `last_seen`은 `2026-03-02T00:00:00Z`이고 `source`는 `flow-example`이다. `.6`은 두 시점 모두 `QUIET`이다.

## 범위·완료 구간 예시

`connectors/seed.sql`은 예제 VRF·주소와 아래 구간을 함께 만든다. `statement_timestamp()`는 **합성 완료 시각**일 뿐이다. 실제 파일에서는 수집을 마친 구간의 실제 종료·완료 시각을 사용한다. `end_at`을 현재 시각이나 미래로 연장해서는 안 된다.

```sql
INSERT INTO ipam.observation_scope
  (scope_id, source, vrf, network, mandatory, freshness_seconds, evidence_type)
VALUES ('example-v4','flow-example','ingest-demo','192.0.2.0/24',true,300,'FLOW_SRC');
INSERT INTO ipam.coverage_interval
  (scope_id, start_at, end_at, completed_at, quality, reason)
VALUES ('example-v4', statement_timestamp() - interval '744 hours',
        statement_timestamp(), statement_timestamp(), 'COMPLETE','OK');
```

- 등록된 `scope_id` 하나에 파일 하나를 결합한다. 동일 IP라도 VRF가 다르면 다른 주소다. 원천과 CIDR 정책은 운영자가 사전 등록하며 DB에서도 등록값 수정을 거부한다. 변경 시 새 범위와 독립된 완료 이력을 등록해야 한다. `mandatory=true`인 모든 일치 범위의 완료 구간이 필요하다. 선택 범위만 있으면 `NO_SCOPE`다. 과거 정책 변경 이력까지 복원하지 않는다.
- 시간 구간은 양끝 포함이다. `freshness_seconds`는 0(기본)~300초다. 연속적으로 확인된 마지막 `end_at` 뒤의 짧은 전송 지연만 허용한다. 내부 공백은 허용하지 않으며 나중에 완료됐다는 이유로 오래된 구간을 갱신하지 않는다. 300초를 설정해도 마지막 실제 종료 시각에서 300초가 지나면 새 보고 없이는 `STALE`이다. 안정적인 현재 조회에는 `statement_timestamp()` 또는 **직전 SQL에서 별도 확보한** 기준 시각을 쓴다. 같은 SQL을 실행하는 도중 `clock_timestamp()`를 계산하면 문장 시작보다 미래여서 판정을 보류할 수 있다.
- `ipam.evidence_at(address_id, 기준시각)`은 현재까지 알려진 유효시각 기준이다. 늦게 도착한 관측·완료 구간은 과거 조회에 반영된다. `received_at`은 파일 수신 시 DB가 지정한다. 당시 시스템이 알던 상태를 재현하는 거래시각 조회가 아니다. `ipam.observation_event.observed_at`, `ipam.last_observation.seen_at`, `ipam.observation_legacy.seen_at` 중 기준시각 이하의 최신 값을 사용한다. 양성 근거가 있으면 수집 공백이 있어도 `SEEN`이다. 만료는 관측 시각 + 720시간 + 1µs부터이며 새 파일이나 별도 정리 작업이 필요 없다.

## 입력 검증과 격리

JSONL은 신뢰하는 로컬 디렉터리에서 쓰기를 마친 일반 파일명으로 전달한다. `read_batch`는 최종 파일명의 심볼릭 링크와 FIFO 등 특수 파일을 거절한다. 열기 전 경로와 열린 파일의 장치·파일 번호, 크기, 수정·상태 변경 시각을 비교하고 읽은 뒤 다시 확인한다. 교체나 불완전한 읽기가 감지되면 파일 전체를 거절한다. 합성 CLI는 `IMPORT_FAILED`, 전용 계정 CLI는 `FILE_FAILED`로 종료한다. 이 검사는 상위 경로를 격리하거나 파일 수정을 막지 않는다.

UTF-8 JSONL, 최대 8 MiB·10,000행, 줄바꿈 제외 행당 최대 4096바이트다. 행의 문자열은 UTF-8 256바이트 이하이며 공백뿐인 값·앞뒤 공백·NUL을 허용하지 않는다. 시간대 `Z` 또는 `±hh:mm`, 초 필수, 소수 초 최대 6자리다. 키 중복이나 알 수 없는 필드는 격리한다.

- 이벤트는 `vrf,ip,observed_at,source,event_id`가 필수다. `scope_id,evidence_type,schema_version`은 생략하거나 등록값과 일치시킨다. 버전은 정수 1이다. 증거 종류는 `FLOW_SRC,ARP,LEASE,SESSION` 중 하나다. `(source,event_id)`가 같고 정규화된 내용이 같으면 재전송, 다르면 최초 내용을 유지하고 `KEY_CONFLICT`로 격리한다. 최신 시각은 증가만 한다.
- 구간 파일은 `start_at,end_at,completed_at,quality,reason`만 받는다. `start_at ≤ end_at ≤ completed_at ≤ received_at`이어야 한다. `COMPLETE/OK`만 완전한 수집이다. `OUTAGE,SAMPLED,DELAYED,INVALID`에는 `OK` 이외의 영문 대문자 원인 코드를 넣는다. 장애 복구 시 누락 이벤트를 먼저 재생하고 검증을 끝낸 구간만 새 완료 시각으로 보고한다.
- 격리 내역은 `ipam.observation_quarantine(scope_id,reason,fingerprint,line_no,received_at)`에 저장한다. 원문 대신 행의 SHA-256을 저장하고 같은 격리를 재전송해도 최초 기록을 유지한다. 손상된 행은 해당 범위의 최근 720시간에 `INVALID` 보고를 남긴다. 다른 범위와의 키 충돌이면 양쪽 모두 기록한다.

장애·격리 보고와 완료 보고가 겹치면 해당 관측 창의 장애 구간 전체를 더 늦은 `completed_at`의 `COMPLETE` 보고로 덮어야 신뢰도가 복원된다. 여러 구간을 이어서 복구할 수 있다. 동시각이나 과거 완료 보고의 재전송은 복구가 아니다. 장애 중에도 양성 근거는 `SEEN`으로 남으며 `covered=false`다. `QUIET`만으로 자동 회수하지 않는다.

020은 한 필수 범위의 완료 보고가 모두 장애보다 늦거나 더 늦은 보고 하나가 720시간 창 전체를 덮을 때 018처럼 완료 구간의 합집합을 재사용한다. 장애보다 늦은 완료 보고가 없으면 장애를 유지한다. 장애의 완료 시각이 모두 같으면 그 시각보다 늦은 완료 구간만 한 번 합쳐 검사할 수 있다.

완료 시각이 섞여 합집합을 그대로 쓸 수 없으면 조회 창과 겹치는 보고를 완료 시각 역순으로 처리한다. 동률에서는 장애를 먼저 검사한다. 양 끝점과 그 사이의 열린 구간을 따로 표시하므로 두 조각이 한 점에서 만나면 연결되지만, 1µs라도 떨어져 있으면 공백이 남는다. 이미 확인한 부분은 건너뛴다. 범위별 보고 수에 따라 정렬 비용과 메모리 사용량은 늘어난다.
