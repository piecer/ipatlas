# 블록·부서 집계 작업자

관측 감사 원장(017)을 설치한 전용 DB는 아래 단독 CLI 대신 [티켓을 남기는 발행 명령](../docs/Observation-Intake.md)을 사용한다. `python -m ops.observations publish --ticket NOC-38`은 한 번 발행하고, `python -m ops.observations schedule --ticket NOC-AUTO --interval-seconds 60`은 포그라운드에서 발행 후 60초씩 기다린다. 둘 다 `--bulk`를 지원한다. 별도 터미널에서 `python -m ops.observations status`로 확인한다.

발행 지연과 대기 적체는 `python -m ops.observations status --diagnose`로 확인한다. 발행 후 `next_command`의 `--after-generation`으로 이전 세대와 비교한다. 잠금만으로 작업자의 정상 여부나 종료 원인을 판단하지 않는다. [경합 종료와 CSV 대기 점검](../docs/Observation-Intake.md#발행-지연과-csv-대기-점검)을 참고한다.

발행 후에는 [verify-rollup](../docs/Observation-Intake.md#발행-세대와-원장-대조)으로 승인된 `/24` 또는 그 하위 대역의 발행 그룹을 같은 시각의 원장과 대조할 수 있다. `members`의 각 비트를 기준으로 세 부서 코드와 할당·활동 상태를 비교한다. 이력 불완전 주소는 발행 대상에서 제외하되 별도 집계한다. `/16` 요약이나 현재 수집 상태를 검증하는 명령은 아니다.

`--details`는 [IP별 차이와 이력 공백](../docs/Observation-Intake.md#ip별-차이와-이력-공백-확인하기)을 집계와 같은 쿼리 결과에서 만든다. 원장에 없는 IP의 발행 비트도 검사하며 중복 소속을 먼저 분류한다. 주소별 추가 조회나 재발행은 없다.

PostgreSQL에 `db/005_read.sql`까지 적용하고 psycopg 3 및 libpq 접속 환경변수를 준비한다. 합성 시험 DB에서 다음을 실행한다. `006`은 최초 한 번만 적용한다.

```bash
psql -X -v ON_ERROR_STOP=1 -f db/006_projections.sql
python -m projections.worker
IPAM_DISPOSABLE=yes python -m unittest -v tests.test_projections
```

- 합성 시험용 `projections.worker` CLI는 DB 시각을 기준으로 한 세대를 커밋한 뒤 `generation`, `as_of`를 출력하고 종료한다. 만료 반영을 위해 미발행 이벤트가 없어도 주기적으로 실행한다. 이 단독 CLI에는 스케줄러가 없다.
- Python에서는 전용 psycopg 연결과 시간대가 있는 `datetime`으로 `projections.worker.refresh(db, as_of)`를 호출한다. 반환값은 세대 번호다. 호출자가 트랜잭션을 커밋하거나 롤백한다. DB 함수는 호출자 권한으로 실행하며 기본 공개 실행 권한은 없다.
- 모든 VRF에서 원장에 존재하는 `/24`마다 `ipam.inventory_at`을 같은 SQL 스냅샷으로 읽는다. 이력이 불완전한 행만 제외한다. 관리·사용·화면 담당 부서의 미지정 값은 `NULL`로 유지한다. 예약과 관측 만료, 대역 이동, 소급 정정도 다음 실행에서 다시 계산한다. 같은 시각에 재실행해도 새 세대로 교체하며 기존 합계에 더하지 않는다.
- 읽을 때는 한 SQL 문 또는 한 REPEATABLE READ 트랜잭션에서 헤드와 동일한 `generation`만 조회한다. 최초 발행 전에는 헤드가 없고, 대상이 없는 세대는 헤드만 있을 수 있다. 허용된 VRF·블록·부서를 필터링한 뒤 `sum(count)`를 사용한다. `/24`보다 좁은 권한은 같은 세대의 `members` 비트맵에서 허용된 끝자리만 합산한다. 비트맵 자체와 건수 0인 그룹은 외부에 노출하지 않는다.
- 이 버전에서 `ipam.outbox.published_at`은 DB 내 집계 발행 표시다. 외부 브로커에 전송하지 않는다. 원장 조회 전에 `changed_at <= as_of`인 미발행 행 중 잠기지 않은 최대 1,024개를 확보한다. 합계 검증 뒤 해당 ID만 표시한다. 후발 커밋, 잠긴 행, 남은 행은 다음 실행 대상이며 최대 ID를 진행 지점으로 사용하지 않는다.
- 헤드와 집계 교체, 발행 표시는 한 트랜잭션이다. 실패하면 모두 롤백하고 기존 세대를 계속 읽는다. 작업자 경합(`55P03`)은 다음 회차에 재시도하고 이전 세대보다 이른 기준 시각(`22023`)은 사용하지 않는다.

## 대규모 원장

v2 서버는 `ops/local.py`의 `MIGRATIONS` 전체가 필요하다. 012는 주소별 유효 구간을 찾는 SQL을 교체한다. 013 적용 후 `python -m projections.worker --bulk` 또는 `refresh(db, as_of, bulk=True)`로 대량 집계를 선택한다. 기본 경로와 동일한 헤드 잠금과 outbox 규칙으로, 주소별 관측 존재 여부를 먼저 합치고 `/24` 안의 위임·필수 관측 범위는 256비트 마스크로 계산한다. 기본 경로와 대량 경로의 전체 그룹·마스크 비교는 `tests/test_bulk.py`에 있다.

014는 기존 세대를 `/16` 단위로도 집계한다. 이후 두 발행기 모두 `/24`를 한 문장으로 넣을 때 같은 트랜잭션에서 `/16` 집계도 생성한다. 세대 교체 외에 집계 행을 직접 편집하지 않는다. 권한이 완전한 `/16`들로만 구성되고 블록별 조회가 아닌 경우 이 요약을 사용한다. 나머지는 `/24` 비트맵을 사용한다. 두 방식 모두 매번 전체를 재계산하며 운영 규모의 주기·용량은 [S4](../docs/S4-Validation.md) 별도 검증 대상이다.

018·019에 이어 020~022를 적용하면 단일 주소, 대량 발행기, 기본 발행기와 지도가 [같은 범위별 장애 복구 판정](../connectors/README.md#입력-검증과-격리)을 사용한다. 대량 발행기는 필수 범위마다, 기본 발행기와 지도는 `inventory_at` 호출 안에서 실제 주소와 일치하는 필수 범위마다 한 번씩 판정한다. 개별 주소의 관측 이력이나 다른 조회 시점의 결과를 공유하지 않는다. [기존 DB 갱신](../docs/Account-Login.md#기존-원장-갱신)은 집계 발행이나 outbox 처리를 수행하지 않는다. `tests/test_bulk.py`의 복구 회귀 시험은 PostgreSQL의 트랜잭션별 읽기 통계(`track_counts=on`)를 사용한다.
