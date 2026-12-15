# IPAtlas 0.1.0 · 2천만 IPv4 주소 관리 프로젝트

기준일 2026-12-16 · 설계 및 첫 실행본 · 합성 데이터 전용

IPAtlas provides large-scale IPv4 address inventory, VRF-aware ownership, usage evidence, and hierarchical visualizations. This initial prototype includes reproducible PostgreSQL tests at 20 million addresses.

## 바로 실행

Python 3.11 이상에서 저장소를 내려받아 실행한다. 기본 포털은 표준 라이브러리만 사용한다.

```bash
git clone https://github.com/piecer/ipatlas.git
cd ipatlas
python -m unittest discover -v
python -m api.server
```

[로컬 포털 열기](http://127.0.0.1:8765/) · 종료는 Ctrl+C. 포트를 바꾸려면 `python -m api.server --port 8766`을 사용한다. 서버는 127.0.0.1에만 바인딩한다. 권한 검사가 없으므로 외부에 노출하거나 운영 자료를 넣지 않는다.

1. `core`의 10.10.10.2에서 개별 지정된 보안팀, .3에서 할당됐지만 98일 전 마지막 관측을 확인한다.
2. .4는 미할당 관측, .112는 판정 불가다. 할당·관측 화면을 번갈아 확인한다.
3. 같은 .2를 `lab`에서 확인하면 플랫폼개발팀으로 바뀐다. 부서 표에서 미지정 64건을 선택한다.
4. 첫 실행은 2개 VRF에 각 256건을 갖는 고정 스냅샷이다. 2천만 건 시험은 별도의 PostgreSQL 절차를 사용한다.

## 문서와 작업 경계

| 문서 | 내용 |
|---|---|
| [전체 설계](docs/IPAM-Design.md) | 범위, 도메인 모델, 데이터 흐름, 정책, 장애 대응 |
| [병렬 구현 계획](docs/IPAM-Plan.md) | 작업별 담당과 의존 관계, 순서, 인수 조건 |
| [검증 보고](docs/IPAM-Validation.md) | 2천만 건 DB 재현, 측정 조건과 한계 |
| [조회 계약](contracts/openapi.yaml) | 로컬 HTTP GET 3종 |
| [주소 원장](db/README.md) · [할당 명령](commands/README.md) | SQL과 경합 검증 |
| [관측 모듈](observation/README.md) · [포털](portal/README.md) | 공통 상태 판정과 화면 시나리오 |
| [혼합 데이터 시험](benchmark/README.md) | 4개 VRF CSV, 초기 적재와 부하 시험 계획 |

## 선택 검증

아래 명령은 Linux나 WSL 기준이다. 별도의 개발용 PostgreSQL 17, psql, createdb, btree_gist 설치 권한과 libpq 환경변수를 준비한다. 새 DB 명칭을 사용하고, 다른 용도로 쓰는 DB에서는 실행하지 않는다. 테스트 스크립트는 데이터를 남긴다.

```bash
set -euo pipefail
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-test.txt
python -m contracts.check
export PGDATABASE=ipam_demo_01
createdb "$PGDATABASE"
psql -X -v ON_ERROR_STOP=1 -f db/001_init.sql -f db/smoke.sql
IPAM_DISPOSABLE=yes python -m api.pg_sample
python -m api.server --sample-db
```

DB 모드는 **시작할 때만** 합성 원장을 읽고 512개 행이 메모리 기준값과 모두 일치하는지 확인한다. 시각은 2026-12-16 08:00 KST로 고정된다. 새로고침은 같은 스냅샷을 조회한다. 운영 DB 연결과 HTTP 쓰기는 구현 범위에서 제외했다. 할당 경합과 대규모 시험은 각각 별도 DB에서 실행한다.
