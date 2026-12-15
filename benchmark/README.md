# 2천만 IPv4 주소의 혼합 할당 시험

이 시험은 할당·예약·차단·미할당이 섞인 원장을 재현한다. `scale/`의 전량 미할당·대역 상속 시험과 데이터 구성이 다르므로 각각 빈 DB를 사용한다. 여기서는 개별 지정 부서와 중복 IP의 VRF 격리를 확인한다. 관측 이벤트와 대역 상속은 생성하지 않는다.

## 재현 절차

프로젝트 루트에서 Python 3.11 이상으로 실행한다. 외부 패키지는 필요 없다.

```bash
python3 -m unittest discover -s benchmark -v
python3 benchmark/generate.py --rows 20000000 | wc -cl
python3 benchmark/generate.py --rows 20000000 | sha256sum
```

DB 적재는 PostgreSQL 16 이상, 같은 버전의 psql과 `btree_gist`가 필요하다. 아래 명령은 **격리된 시험 서버**에서 실행한다. `PGHOST`와 `PGUSER`를 해당 서버로 지정하고 대상이 맞는지 확인한다.

```bash
set -euo pipefail
DB=ipam_bench_smoke
N=1024
createdb "$DB"
psql -X -d "$DB" -v ON_ERROR_STOP=1 -f db/001_init.sql
python3 benchmark/generate.py --rows "$N" --vrfs 4 |
  psql -X -d "$DB" -v expected_rows="$N" -f benchmark/load.psql
psql -X -d "$DB" -c "SELECT vrf,ip,department_code FROM ipam.current_address WHERE ip='10.0.0.1' ORDER BY vrf"
psql -X -d "$DB" -c "SELECT state,count(*) FROM ipam.allocation GROUP BY state"
psql -X -d "$DB" -c "SELECT count(*) AS addresses FROM ipam.address"
```

미할당 수는 전체 주소 수에서 이 시험의 할당 이력 행 수를 빼서 구한다. 주소당 열린 구간이 최대 1개인 초기 데이터에만 적용된다. `N=100000`, `1000000`, `20000000` 순으로 늘릴 때마다 새 DB 이름을 쓴다. CSV를 임시 테이블에 복사하고 입력 행 수를 확인한 뒤 단일 트랜잭션으로 적재한다. 원장에 VRF나 부서가 이미 있으면 거부한다. 대량 실행 전 작은 단계에서 인덱스·임시 파일·WAL 증가량과 지연된 외래 키 검사에 쓰이는 메모리를 측정한다. 여유가 부족하면 VRF 단위로 적재를 분할하는 기능을 먼저 추가한다.

## 데이터 계약과 검증 결과

- 헤더는 `vrf,ip,allocation,department_code`이고 인코딩은 ASCII, 줄바꿈은 LF다. 기본 1,024행이며 VRF 수 범위는 1~64, 전체 행 범위는 1~(VRF 수 × 16,777,216)이다.
- 각 VRF에서 10.0.0.0부터 순차 생성한다. 나머지는 앞 VRF부터 한 행씩 배정한다. 같은 IP가 VRF별로 반복되므로 키는 `(vrf, ip)`다. 2천만 행이면 b000~b003에 각 500만 행이다.
- 완전한 /24마다 .0과 .255는 시험용 차단, 나머지는 할당 180개, 예약 12개, 미할당 62개이다. 이 규칙은 시험 데이터에만 적용한다. 할당과 예약에 D0001~D0064를 지정하며 다른 행은 부서가 비어 있다. 유효 시작은 2020-01-01 00:00 UTC다.

| 검증 범위 | ASSIGNED | RESERVED | BLOCKED | FREE |
|---|---:|---:|---:|---:|
| PostgreSQL 17.12 실제 적재 및 뷰 조회 | 720 | 48 | 8 | 248 |
| 2천만 행 CSV 스트림 집계 | 14,062,498 | 937,499 | 156,252 | 4,843,751 |

생성기 테스트 5건 통과. DB에서 10.0.0.1은 VRF 순서대로 D0001, D0018, D0035, D0052로 조회됐다. 중복 적재와 목표 대비 한 행 부족한 적재가 모두 거부됐고 기존 1,024행은 유지됐다. 2천만 행 혼합 원장의 DB 부하 시험은 남아 있다. CSV 스트림은 헤더 포함 20,000,001줄, 615,605,451바이트이며 SHA-256은 `cdfdff51bf3dc0c366f59a0d53461cef7fd46d9f2dbc65f10c8ff37ec3dabfcb`다.

## 통합 후 부하 시험 계획

1. API 클라이언트 기준으로 단일 IP 50%, /24 지도 30%, /16 통계 10%, 전체·부서 통계 각 5%를 무작위로 섞는다. 4개 VRF의 동일 IP, 완전한 /24와 마지막 부분 /24, 존재하지 않는 주소를 정확성 시험에 별도 포함한다.
2. 읽기 단독과 관측 갱신 병행을 구분한다. 워밍업 5분 후 동시 사용자 1·10·50명으로 각 15분씩 3회 측정한다. 각 요청 유형별로 표본 1,000건 미만이면 시간을 늘린다. 환경 사양·버전·갱신률·캐시 상태를 함께 남긴다.
3. 유형별 p95 목표는 단건 100ms, /24 200ms, /16 500ms, 전체 및 부서별 1초 이내다. p50·p99·오류율·처리량·DB 대기·WAL·집계 지연도 기록한다. VRF 혼선, 상태별 합계 불일치, 중복 할당은 한 건이라도 실패로 판정한다.
