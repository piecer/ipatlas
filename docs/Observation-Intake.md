# 부서 배정 후 첫 IP 할당

대역을 배정하면 주소 원장이 생기지만, 그 안의 IP가 비어 있다는 증거는 생기지 않는다. **주소 탐색**에서 `미할당 · 판정 불가`로 보이면 먼저 수집 상태를 확인한다. 최근 30일 동안 필수 원천에서 빠짐없이 수집했고 그 주소가 관측되지 않은 경우에만 신규 할당을 검토한다.

기존 DB는 [원장 갱신 절차와 역할별 실행 권한](Account-Login.md#기존-원장-갱신)을 확인한다. 범위·주소를 검사하는 CLI에는 VRF 관리망을 저장하는 026이 필요하다. 아래 `install`은 원장 마이그레이션을 대신하지 않는다. 미리보기는 저장된 구간과 검사 파일의 후보를 합쳐 같은 복구 판정을 쓰며 원장에는 쓰지 않는다.

## 1. DB 운영자: 관측 이력 설치와 범위 등록

[전용 DB 계정 설치](Account-Login.md)와 최초 관리자 설정(016) 후 `install`로 관측 작업 감사 테이블(017)을 **한 번만** 설치한다. [소규모 운영](Small-Site.md)에서 이미 설치했다면 반복하지 않는다. 범위 등록은 [대역 배정](Initial-Setup.md) 후 진행한다. 아래 예시는 `west-hq`의 `10.10.32.0/24`가 이미 `HQ-ENG`에 배정된 경우다. DB 대상과 백업을 확인하고 이전 반입·발행 작업을 중지한다. `IPAM_DISPOSABLE=yes`를 설정하지 않는다. 기존 웹 로그인이나 체험 환경에는 017이 필요하지 않다.

**기존 관측 범위가 있다면 먼저 중단한다.** 설치 전 `SELECT scope_id, vrf, network, mandatory FROM ipam.observation_scope;`로 확인한다. 이 절차는 신규 범위용이며 등록 감사 기록이 없는 기존 범위를 자동 인수하지 않는다. 같은 ID를 다시 등록하면 `SCOPE_EXISTS`, 기존 범위로 반입하면 `UNKNOWN_SCOPE`가 된다. 새 ID를 추가해도 기존 필수 범위의 수집 요건은 남는다. 이력을 지우거나 필수 조건을 완화하지 말고 기존 원천의 연속성·권한·감사 이관 계획을 먼저 확정한다.

```sh
python -m ops.observations install
```

### 등록 전: 비식별 표본 검사

`inspect-source`는 017 설치 후 **아직 등록하지 않은 범위**를 대상으로 한다. 원천 담당자와 제품·내보내기 형식, VRF·CIDR, 증거 종류·방향, 수집 주기, 누락·표본 수집 여부와 재생 방법을 대조한다. 승인된 로컬 일반 파일을 닫은 뒤 아래처럼 종류별로 한 파일씩 검사한다. 파일의 값을 보고 원천이나 범위를 정하지 않는다.

**파일 전달 규칙**: 등록 전후 검사와 반입 모두 신뢰할 수 있는 로컬 디렉터리에 쓰기를 끝낸 일반 파일을 사용한다. 수집기는 별도 이름으로 파일을 완성한 뒤 고유한 이름으로 전달한다. `latest.jsonl` 같은 심볼릭 링크가 아니라 실제 파일명을 지정한다. 담당자가 검토한 파일은 반입이 끝날 때까지 수정하거나 교체하지 않는다.

```sh
python -m ops.observations inspect-source --scope branch-32 \
  --vrf west-hq --cidr 10.10.32.0/24 --source branch-flow \
  --evidence-type FLOW_SRC --freshness-seconds 300 --kind events sample-events.jsonl
python -m ops.observations inspect-source --scope branch-32 \
  --vrf west-hq --cidr 10.10.32.0/24 --source branch-flow \
  --evidence-type FLOW_SRC --freshness-seconds 300 --kind coverage sample-coverage.jsonl
```

- `--kind`는 필수다. 아래의 등록 후 검사와 같은 JSONL 제한·행 판정·해시·건수 형식을 쓴다. 이벤트는 주소 원장과 원천별 기존 이벤트 키도 대조한다. 구간은 행마다 제안한 `scope_id`와 일치해야 한다. 결과의 원천·증거 종류·허용 지연은 **제안값**이지 파일이 입증한 값이 아니다.
- 종료 2와 JSON은 격리 예상 행이 있거나, `overlaps_mandatory=true`이거나, 아래 `diagnostic_limits.status`가 `REVIEW` 또는 `NOT_CHECKED`라는 뜻이다. 중첩 경고는 같은 VRF의 기존 필수 범위와 CIDR이 겹치면 원장 IP나 등록 감사 기록이 없어도 발생한다. 다른 범위의 ID는 출력하지 않는다.
- 종료 0은 위 경고가 없다는 뜻이다. `OUTAGE` 같은 유효한 장애 보고도 0일 수 있으므로 `quality_counts`를 별도로 확인한다. 실제 수집의 진위나 완전성, 할당 가능 여부는 판정하지 않는다. 종료 1은 `NOT_DELEGATED`, `SCOPE_EXISTS`, 파일 오류 등 검사 실패다. 인자 오류는 JSON 없이 2다.
- 파일마다 별도 읽기 전용 스냅샷을 사용한다. 티켓은 필요 없으며 등록·반입·격리·감사 기록을 남기지 않는다. 범위 ID나 대역을 선점하지 않는다. 검사 중이나 이후에 원장·키·등록 상태가 달라질 수 있다. **검사 성공만으로 등록하지 않는다.** 등록 승인 후에도 실제 파일은 2절에 따라 다시 검사한다.

#### 진단 상한 사전 점검

`diagnostic_limits`는 **제안한 필수 범위 하나를 추가한 경우**를 같은 스냅샷에서 계산한다. `address-coverage`와 `block-coverage`의 상한(`scope_limit`)은 각각 32개다. 같은 원천·같은 CIDR이라도 범위 ID가 다르면 따로 센다. 필수가 아닌 범위, 다른 VRF, 원장 IP가 하나도 없는 범위는 세지 않는다.

- `address_count`와 `max_scopes_per_ip`는 제안한 CIDR 안의 원장 IP 수와 한 IP에 동시에 적용될 최대 필수 범위 수다. 대상이 없으면 각각 0과 `null`이다.
- `blocks`는 제안과 겹치는 `/24`를 주소순으로 보여 준다(최대 256개). 제안이 `/32`여도 해당 `/24` **전체 원장**을 기준으로 계산한다. 각 행의 `scope_count`는 원장 IP에 하나라도 적용되는 서로 다른 필수 범위 수다. 여러 IP에 걸친 범위는 한 번만 센다. 각 행의 `address_count`, `max_scopes_per_ip`, `over_limit_ip_count`는 해당 `/24`의 원장 IP 수, IP별 최댓값, 상한을 넘은 IP 수다.

| `blocks`의 `status` | 확인할 사항 |
|---|---|
| `WITHIN_LIMIT` | 범위 수가 상한 이하다. 등록 이력이나 실제 수집 상태는 별도로 확인한다. |
| `NARROW_BLOCK` | 대역 전체만 초과한다. `suggested_prefix`는 원장이 있는 모든 조각이 상한에 들어오는 가장 짧은 공통 접두 길이다. 예를 들어 27이면 승인된 범위 안에서 `/27` 또는 더 작은 대역으로 나누어 같은 `--as-of`로 조회한다. |
| `ADDRESS_LIMIT_EXCEEDED` | 한 IP부터 초과한다. 그 IP는 `/32`로도 해결되지 않는다. 등록 전에 원천 담당자와 필수 요건을 재검토한다. |
| `EMPTY_BLOCK` | 이 `/24`에 원장 IP가 없다. 배정과 원장을 대조한다. |

예를 들어 `.4`부터 `.36`까지 각 IP에 서로 다른 `/32`가 하나씩 적용되면 한 IP의 최댓값은 1이지만 `/24` 전체에는 33개가 걸린다. `/26` 하나에도 33개가 모두 들어가므로 `/27`을 안내한다. `NARROW_BLOCK` 이외에는 `suggested_prefix`가 `null`이다.

제안 범위에 원장이 있고 모든 행이 `WITHIN_LIMIT`일 때만 상위 상태도 `WITHIN_LIMIT`이다. 그 밖에는 `REVIEW`다. 권한 때문에 전체를 확인할 수 없으면 `NOT_CHECKED`(미검사)와 상한만 표시한다. **검사 결과는 등록을 차단하거나 승인하지 않는다.** 실제 진단은 여전히 상한 초과 시 일부 결과 없이 `TOO_MANY_SCOPES`로 중단한다. 이를 수집 실패로 해석하거나 필수 조건을 임의로 해제하지 않는다.

### 승인된 필수 범위 등록

```sh
python -m ops.observations register --ticket NOC-32 --scope branch-32 \
  --vrf west-hq --cidr 10.10.32.0/24 --source branch-flow \
  --evidence-type FLOW_SRC --freshness-seconds 300
```

- 등록 전 VRF, 원천, 실제 수집 범위를 확인한다. 해당 VRF의 관리망(예시 `10.10.0.0/16`) 안에서 **하나의 부서 배정 구간에 포함되는** 정렬된 IPv4 CIDR만 허용한다. 원천 유형은 `FLOW_SRC`, `ARP`, `LEASE`, `SESSION` 중 하나다. 범위 ID, 원천 ID, 티켓은 영문자 또는 숫자로 시작하고 이후 `_.:-`도 쓸 수 있다(최대 64자).
- 등록한 범위는 필수이며 변경하거나 덮어쓰지 않는다. 확인 없이 같은 대역의 다른 범위를 추가하면 둘 다 충족하기 전까지 할당이 보류된다. 범위는 부서가 아니라 VRF와 CIDR에 묶인다. 이관·회수해도 자동 삭제되거나 다른 CIDR로 이동하지 않는다. 원천 변경이나 폐기는 별도 정책 검토가 필요하다.
- `--freshness-seconds`는 수집을 마친 시각 이후의 전송 지연 허용치(0~300초)다. 내부 누락을 메우지 않으며, 0이면 종료 직후에도 판정이 만료될 수 있다. 실제 수집 주기와 승인된 지연 한도에 맞춘다.

## 2. 관측 담당자: 이벤트와 구간 반입

운영자가 출처·VRF·시각·누락 여부를 확인한 로컬 일반 파일만 사용한다. 이벤트를 먼저 넣고, 해당 구간의 모든 파일과 격리 내역을 대조한 뒤에만 완료 구간을 넣는다. **입력 파일이 없다는 이유로 완료 구간을 생성하지 않는다.** 시각을 현재로 덮어쓰거나 30일을 임의로 채우지 않는다. CLI는 원천의 진위나 수집 완전성을 대신 보증하지 않는다.

### 이벤트와 구간을 순서대로 미리 보기

같은 필수 범위의 지연 이벤트와 구간 보고가 모두 준비됐다면, 대역과 관측 이력 조회 승인을 받은 DB 운영자가 `inspect-replay`로 순서에 따른 변화를 확인할 수 있다. **검사만 하며 두 파일을 반입하거나 완료 구간을 만들지 않는다.** 장애 신고를 이 검사 때문에 미루지 않는다.

```sh
python -m ops.observations inspect-replay --scope branch-32 --cidr 10.10.32.0/24 \
  --preview-at 2026-12-17T15:00:00.000001Z --events events.jsonl --coverage coverage.jsonl
```

`events`와 `coverage`는 각 파일 전체에 대한 기본 `inspect-events`, `inspect-coverage`와 같은 형식의 검사 결과다. 두 파일에 같은 등록 범위와 DB 수신 기준 시각을 적용하고 각 파일을 한 번씩 읽는다. `events.sha256`과 `coverage.sha256`은 각각 읽은 바이트의 해시다. 두 파일이 동시에 생성됐거나 같은 구간의 모든 이벤트가 도착했음을 보장하지 않는다.

`replay_preview`는 지정 대역의 원장 IP만 한 읽기 전용 스냅샷에서 계산한다. `as_of`와 `window_start`는 기준 시각과 그 720시간 전이다. 두 시각을 포함한다. `address_count`는 원장 IP 수, `not_in_inventory_count`는 원장에 없는 주소 수다.

| 단계 | 반영하는 근거 |
|---|---|
| `before` | 현재 DB에 있는 관측과 수집 구간 |
| `after_events` | 이벤트 파일의 신규 관측 추가. 수집 공백은 그대로 유지 |
| `after_coverage` | 앞 단계에 구간 보고 추가. 다른 필수 범위의 장애는 그대로 유지 |

각 단계는 [원장 대조](#반입-전후의-관측-상태를-원장과-대조하려면)의 `activity` 네 값과 `incomplete_count`를 보여 준다. 예를 들어 미관측 여부를 알 수 없던 256개 중 1개가 새로 관측되면 `SEEN`은 1개지만 256개 모두 수집 불완전이다. 이후 수집이 완전히 복구되면 1개는 `SEEN`을 유지하고 나머지 255개만 `QUIET`가 된다. **독립적으로 검사한 두 파일의 변화량을 더하지 않는다.**

**구간 반입 뒤에도 수집이 불완전하다면** 위 명령에 `--faults`를 붙인다. 기존 집계와 두 파일의 검사 결과는 그대로 두고 `replay_preview.scope_coverage`에 `--scope`로 지정한 범위의 판정만 추가한다.

- `before`는 반입 전과 이벤트만 반입한 뒤에 공통으로 적용된다. `after`는 구간 파일까지 반영한 결과다. 두 값은 같은 시각의 [구간 파일 장애 진단](#반입-후에도-남을-장애별-공백-확인하기)과 같은 형식이다. 각 시점에 장애 최대 32건(`faults_more`), 장애마다 공백 최대 32개(`gaps_more`)를 표시한다.
- `faults`가 비어도 `COVERAGE_GAP`이나 `STALE`일 수 있다. 먼저 `covered`, `coverage_reason`, `gaps`를 확인한다. `after.covered`가 참인데 `after_coverage.incomplete_count`가 남으면 다른 필수 범위도 점검한다. 다른 범위의 장애는 대역 집계에만 반영하며 ID나 장애 내역은 표시하지 않는다.

입력과 종료 코드:

- 예시의 필수 인자 다섯 개는 각 한 번씩 지정한다. `--cidr`은 등록 범위 안에 완전히 포함되는 정규 IPv4 `/24`~`/32` 한 곳이다. 두 JSONL 경로는 다르게 지정하고 파일별로 8 MiB·10,000행 한도를 지킨다. `--cidr`은 두 파일의 검사나 실제 반입 범위를 줄이지 않는다.
- 종료 0은 두 파일 모두 격리 예상 행이 없다는 뜻이다. 복구 성공이나 할당 승인이 아니다. 한 파일이라도 격리가 예상되면 두 검사 결과를 모두 반환하되 `--faults` 여부와 무관하게 `replay_preview`는 `null`이고 종료 2다. 이때는 대역의 원장 IP와 중첩 필수 범위를 확인하기 전에 예측을 생략하므로 해당 검사까지 통과했다는 뜻이 아니다. 필수 인자 누락 등 구문 오류는 JSON 없이 종료 2다.
- 중복 인자·동일 경로 지정·잘못된 시각 또는 대역은 `INVALID_INPUT`, 등록 범위를 벗어나면 `OUT_OF_SCOPE`다. 정상 파일이어도 원장이 비면 `EMPTY_BLOCK`, 필수 범위 32개 초과 시 `TOO_MANY_SCOPES`, 등록 이력이 빠지면 `UNKNOWN_SCOPE`다. 파일·권한 오류와 마찬가지로 부분 결과 없이 종료 1이다.
- 실제 반입은 아래 절차대로 **이벤트부터** 검토한 해시로 실행한다. 결과와 해당 구간의 모든 이벤트·격리 내역을 원천과 대조한 뒤에만 완료 보고를 별도 해시로 반입한다. 두 작업은 하나의 트랜잭션이 아니다. 중간에 다른 반입이 있었다면 다시 검사하고 각 단계에서 같은 시각의 `block-coverage --activity`와 비교한다.

### 등록 후 이벤트 파일 읽기 전용 검사

원천 담당자와 먼저 제품·내보내기 형식, VRF·CIDR, 증거 종류와 방향, 수집 주기, 누락·표본 수집 여부 및 재생 방법을 확정한다. 승인된 수집기에서 내보낸 **정규화 이벤트 JSONL** 한 파일을 닫은 뒤 검사한다. 원본 패킷이나 장비별 로그를 자동 변환하지 않는다. 발신 기록은 관리망 내부 발신과 VRF를 원천에서 확인한다. 고객 식별자를 이벤트 ID로 쓰지 않는다.

```sh
python -m ops.observations inspect-events --scope branch-32 events.jsonl
```

- 017에 등록 이력이 있는 범위만 검사한다. 티켓 없이 DB의 한 읽기 전용 스냅샷에서 원장과 기존 관측을 대조한다. 파일·관측·격리·수집 구간·감사 기록은 변경하지 않는다. 이 검사는 수집 장애 신고나 실제 반입을 대신하지 않는다.
- 결과의 `source`, `vrf`, `cidr`, `evidence_type`, `scope_id`를 원천과 대조한다. `rows`는 `would_accept`(신규), `would_duplicate`(중복), `would_quarantine`(격리 예상)의 합이다. 파일 내에서는 같은 원천 키로 먼저 들어갈 수 있는 유효 행을 기준으로 이후 행을 판단한다. `issues`에는 사유별 건수(`count`)와 첫 행 번호(`first_line`, 1부터)만 남기며 원문이나 이벤트 ID는 출력하지 않는다.
- 종료 코드 0은 격리 예상 없음, 1은 검사 실패, 2와 JSON 결과는 격리 예상이다. 이상이 있으면 원천을 확인하고 영향을 받는 구간의 장애 보고를 별도로 처리한다. 잘못된 행을 지우고 완료 보고로 덮지 않는다.

#### 이벤트 반입으로 새로 관측될 IP 수 확인하기

`inspect-events --activity-at`은 이 파일로 기준 시각의 `SEEN` 주소가 몇 개 늘어날지 보여 준다. 예를 들어 같은 주소에 신규 이벤트가 3건 있어도 새로 관측되는 주소는 최대 1개다. 다른 원천에서 이미 관측한 주소라면 0개다.

```sh
python -m ops.observations inspect-events --scope branch-32 \
  --activity-at 2026-12-17T15:00:00.000001Z events.jsonl
```

기본 검사 결과에 `activity_preview`만 추가한다. 원문, 개별 IP·이벤트 ID·관측 시각, 다른 원천의 이름은 출력하지 않는다. 격리 예상 행이 하나라도 있으면 일부 행만으로 예측하지 않고 `activity_preview`는 `null`이며 종료 2다.

- `as_of`와 `window_start`는 UTC 기준 시각과 그 720시간 전이다. 두 경계 모두 포함한다. 수신 시각이 아니라 **관측 시각**으로 분류한다.
- `accepted_before_window`, `accepted_in_window`, `accepted_after_as_of`는 각각 기간 이전·기간 안·기준 시각 이후의 **신규 반입 예상 행 수**다. 합계는 `would_accept`다. DB에 이미 있거나 파일 안에서 반복된 동일 이벤트는 제외한다. 과거 기준 시각 이후라도 DB 수신 시각까지의 정상 이벤트는 반입할 수 있다.
- `in_window_address_count`는 기간 안 신규 행에 등장하는 서로 다른 원장 IP 수다. 이 중 같은 VRF에서 어느 원천으로든 이미 `SEEN`인 수가 `already_seen_count`, 이번 반입으로 `UNKNOWN` 또는 `QUIET`에서 `SEEN`으로 바뀔 수가 `newly_seen_count`다. 두 수의 합은 `in_window_address_count`다. 중복만 있는 파일이면 모두 0이다.
- `--activity-at`은 등록 후 `inspect-events` 전용이며 `--scope`와 시각을 각각 한 번 지정한다. 시각은 초와 시간대(`Z` 또는 `±HH:MM`)가 필요하고 소수 초는 최대 6자리다. 형식 오류, 중복 지정, DB 트랜잭션 시작 이후 또는 UTC 720시간 창을 만들 수 없는 시각은 `INVALID_INPUT`으로 종료 1이다. 값 누락 등 구문 오류는 JSON 없이 종료 2다.

현재 DB에 남은 원천별 최신 관측, 과거 이벤트와 이전 기록을 한 읽기 전용 스냅샷에서 대조한다. **수집 공백이 있어도 관측은 유효하다.** 이 검사는 미사용·할당 가능 여부를 판단하거나 수집 공백을 복구하지 않는다. 다른 작업자가 반입하면 결과가 달라질 수 있으므로 검토한 파일의 해시를 대조해 반입한 뒤 같은 기준 시각으로 확인한다.

#### 대역별 관측 상태 변화 확인하기

대역 전체 조회 승인을 받은 DB 운영자는 `--activity-at`에 `--activity-cidr`를 추가한다. 등록한 범위와 같은 VRF에서 그 범위 안에 완전히 포함되는 정규 IPv4 `/24`~`/32` 한 곳만 지정한다. **파일 전체를 읽기 전용으로 검사한다.** 대역 지정은 추가 집계에만 적용되며, 나중에 `events`로 반입할 행을 제한하지 않는다.

```sh
python -m ops.observations inspect-events --scope branch-32 \
  --activity-at 2026-12-17T15:00:00.000001Z --activity-cidr 10.10.32.0/24 events.jsonl
```

`activity_preview`의 기존 수치는 파일 전체 기준이다. `activity_preview.block`은 파일에 없는 IP도 포함해 지정 대역의 원장 전체를 같은 시각·스냅샷에서 계산한다. 개별 IP 목록, 이벤트 ID, 다른 원천이나 범위의 이름은 출력하지 않는다.

- `cidr`, `address_count`, `not_in_inventory_count`는 조회 대역, 원장 IP 수와 원장에 없는 주소 수다. `incomplete_count`는 필수 수집 범위 중 하나라도 요건을 충족하지 못한 원장 IP 수다. 이벤트 반입만으로 이 수는 바뀌지 않는다.
- `before`와 `after`는 각각 반입 전과 예상 반입 후다. `seen_count`는 최근 720시간에 관측된 IP, `quiet_count`는 관측이 없고 수집 요건을 충족한 IP, `unknown_count`는 관측이 없고 수집이 불완전한 IP 수다. 세 수의 합이 `address_count`다. `seen_incomplete_count`는 `seen_count` 중 수집이 불완전한 IP 수이므로 더하지 않는다.
- 대역의 `newly_seen_count`는 `from_quiet_count`와 `from_unknown_count`의 합이다. 예를 들어 새로 관측될 5개 중 2개가 `UNKNOWN`이었다면 `unknown_count`는 2만큼 줄고 `seen_incomplete_count`는 2만큼 늘어난다. 수집 장애가 해결되거나 IP 할당이 승인된 것은 아니다.
- `--activity-at` 옵션 생략·대역 중복·대역 형식 또는 관리 범위 위반은 `INVALID_INPUT`, 등록 범위를 벗어난 대역은 `OUT_OF_SCOPE`다. 격리 예상 행이 있으면 대역 판정 없이 `activity_preview: null`로 종료 2다. 유효 파일이라도 원장이 비면 `EMPTY_BLOCK`, 해당 원장에 적용되는 필수 범위가 32개를 넘으면 `TOO_MANY_SCOPES`, 등록 이력이 없으면 `UNKNOWN_SCOPE`로 부분 집계 없이 종료 1이다.

### 검사한 이벤트 반입

검사와 같은 DB·범위를 사용한다. 아래 `REVIEWED_SHA256`은 담당자가 검토한 결과의 `sha256`(소문자 16진수 64자리)으로 설정한다. 반입 직전에 다시 계산한 값으로 대체하지 않는다.

```sh
python -m ops.observations events --ticket NOC-33 --scope branch-32 \
  --expect-sha256 "${REVIEWED_SHA256:?검사 결과의 sha256을 먼저 설정하세요}" events.jsonl
```

`inspect-source`, `inspect-events`, `inspect-coverage`, `inspect-replay`, `events`, `coverage`는 파일 오류 시 종료 1로 중단하며 반입·격리·감사 기록을 남기지 않는다.

- `FILE_FAILED`: 열기 실패, 최종 파일명의 심볼릭 링크, FIFO 등 일반 파일이 아닌 입력, 읽기 전후에 감지된 파일 교체·크기·수정 시각·메타데이터 변경 또는 불완전한 읽기다. 원천이 파일을 닫았는지 확인하고 실제 일반 파일부터 다시 검사한다. 해시가 일치해도 링크는 허용하지 않는다.
- `EMPTY_BATCH` 또는 `FILE_TOO_LARGE`: 빈 파일이거나 용량·행 수 상한을 초과했다.
- `FILE_CHANGED`: `events` 또는 `coverage`에서 `--expect-sha256`과 줄바꿈을 포함한 실제 바이트의 해시가 다르다. 이 옵션을 생략하면 이전에 검토한 파일과의 일치는 확인하지 않는다.

파일 상태 비교는 변경을 감지하기 위한 것이지 파일을 잠그거나 상위 디렉터리 전체를 검증하는 기능이 아니다. 검사와 반입 사이의 교체를 확인하려면 `--expect-sha256`을 사용한다. 해시는 **파일만** 대조한다. 원천 인증, 범위 선택, 검사 결과를 보증하지 않는다. 검사 후 다른 작업자가 같은 키를 반입하거나 시각이 달라지면 결과가 바뀔 수 있다. 실제 반입 시 모든 행을 다시 판정하고 결과와 감사 기록을 확인한다.

### 수집 구간 검사와 반입

이벤트와 구간은 별도 파일이다. 장애는 확인 즉시 보고하고, 완료 보고는 관련 이벤트·격리 내역을 원천과 대조한 뒤에만 반입한다. 먼저 해당 범위의 구간 파일을 읽기 전용으로 검사한다.

```sh
python -m ops.observations inspect-coverage --scope branch-32 coverage.jsonl
```

- 이벤트 검사와 같은 건수·사유·종료 코드에 `quality_counts`가 추가된다. 이 값은 **중복을 포함한 유효 입력 행**의 품질별 건수다. 격리 예상 행은 제외하고 0건인 품질은 생략한다. 합계는 `would_accept + would_duplicate`와 같다.
- 같은 `scope_id`에서 시작·종료·완료 시각과 품질·사유가 모두 같으면 중복이다. 시간대 표기가 달라도 같은 순간이면 같은 시각이다. DB에 없는 구간이 파일에서 반복되면 첫 행만 신규다.
- **종료 코드 0은 복구 판정이 아니다.** 예를 들어 유효한 장애 보고 한 줄도 `quality_counts`가 `{"OUTAGE": 1}`로 나오며 0으로 종료한다. `COMPLETE` 건수만으로는 30일 연속성, 다른 필수 원천의 공백, 지연 한도나 할당 가능 여부를 알 수 없다. 검사는 장애를 등록하거나 해제하지 않는다.

#### 구간 파일로 복구될지 미리 확인하기

등록된 필수 범위 한 곳에 대해, 조회한 지도나 이력의 기준 시각을 `--preview-at`에 넣어 같은 시점의 실제 판정과 예상 판정을 비교한다. 파일을 읽기만 하며 장애 등록·복구·발행·승인은 하지 않는다.

```sh
python -m ops.observations inspect-coverage --scope branch-32 \
  --preview-at 2026-12-17T15:00:00.000001Z coverage.jsonl
```

- 옵션을 붙이면 기존 검사 결과에 `coverage_preview`만 추가된다. `before`는 현재 DB의 근거, `after`는 같은 읽기 전용 스냅샷에 **검사한 파일**을 더한 결과다. 두 값은 `scope-status --gaps --as-of`의 `operation`을 제외한 전체 필드다. `covered`, `coverage_reason`, `fault`, `last_complete_end`와 대표 원인에 남은 `gaps`(최대 32개, 양 끝 포함 여부 표시), `gaps_more`를 비교한다.
- 예를 들어 `before.coverage_reason`과 `after.coverage_reason`이 모두 `OUTAGE`여도 남은 구간이 줄 수 있다. 완료 시각이 장애 보고와 같으면 복구되지 않는다. 중복만 있으면 전후가 같고, 새 장애 보고를 반영해 수집이 불완전해질 수도 있다. 다른 필수 범위나 IP 할당 가능 여부는 예측하지 않는다.
- 격리 예상 행이 하나라도 있으면 실제 반입 시 `INVALID` 구간이 추가될 수 있어 `coverage_preview`는 `null`이고 종료 2다. 유효한 파일이면 복구 여부와 무관하게 종료 0이다. `--preview-at` 없이 실행하면 기존 파일 검사 결과만 나온다.
- `--preview-at`은 `inspect-coverage`에서 선택 사항이고 `inspect-replay`에서는 필수다. `--scope`와 시각을 각각 한 번만 지정한다. 시각은 `--as-of`와 같은 형식·범위(초와 시간대 필수, 소수 초 최대 6자리, DB 트랜잭션 시작 이후 및 720시간 창을 만들 수 없는 과거 제외)다. 중복 지정·잘못된 시각은 `INVALID_INPUT`으로 종료 1, 값 누락 등 구문 오류는 JSON 없이 종료 2다.

#### 반입 후에도 남을 장애별 공백 확인하기

서로 겹친 장애 중 일부만 복구될 수 있다. 예를 들어 긴 장애의 중간에 지연 보고가 겹쳤다면, 그 부분을 복구해 지연 보고가 사라져도 원래 장애의 앞뒤 두 구간은 남는다. 파일 반입 전에 두 보고를 모두 확인하려면 `--preview-at`에 `--faults`를 추가한다.

```sh
python -m ops.observations inspect-coverage --scope branch-32 \
  --preview-at 2026-12-17T15:00:00.000001Z --faults coverage.jsonl
```

- `coverage_preview.before`와 `after` 각각에 [장애 목록](#같은-범위에서-장애가-겹쳤다면) `faults`와 `faults_more`가 추가된다. 양쪽 모두 장애 최대 32건, 장애마다 `gaps` 최대 32개와 `gaps_more`를 표시한다. 전후 목록을 따로 계산하므로 표시 한도 밖의 장애가 복구 뒤 처음 보일 수도 있다. 목록의 순번으로 보고를 짝짓지 않는다.
- 같은 구간·품질이라도 `completed_at`이 다르면 별도 장애다. 정상 보고가 장애보다 늦게 완료돼야 그 장애의 공백에서 차감한다. 품질과 시작·종료·완료 시각이 같은 보고는 한 번만 표시하며 사유는 노출하지 않는다. 실제 중복 건수와 `quality_counts`는 기존 파일 검사 기준을 유지한다.
- `--impact-cidr`와 함께 써도 장애 목록은 검사 대상 범위만 보여 준다. 다른 필수 범위의 장애는 대역의 수집 판정에 반영된다. `inspect-coverage --preview-at`에 `--faults`만 추가하면 주소 원장 조회 권한은 필요 없다. `inspect-coverage`에서 `--preview-at` 없이 `--faults`를 쓰면 `INVALID_INPUT`으로 종료 1이다.
- 격리 예상 시에는 여전히 `coverage_preview`가 `null`이다. 빈 장애 목록이나 검사 종료 0은 복구 확인이 아니다. 반입 후 같은 시각의 `scope-status --scope branch-32 --as-of 2026-12-17T15:00:00.000001Z --faults --gaps`와 `after`를 대조한다.

#### 파일 반입으로 판정이 바뀌는 IP 확인하기

대역 전체의 조회 승인을 받았다면 `--preview-at`과 함께 `--impact-cidr`를 한 번 지정한다. `block-coverage --assume-recovered`처럼 완전 복구를 가정하지 않고 **검사한 구간 파일 한 개**가 실제로 바꿀 수집 판정만 예측한다. VRF는 파일의 대상 범위에 등록된 값을 사용한다.

```sh
python -m ops.observations inspect-coverage --scope branch-32 \
  --preview-at 2026-12-17T15:00:00.000001Z --impact-cidr 10.10.32.0/24 coverage.jsonl
```

기존 `before`, `after`는 한 수집 범위의 판정이다. `coverage_preview.block`은 같은 기준 시각·읽기 전용 스냅샷에서 대역의 다른 필수 범위까지 반영한 결과다.

- `cidr`, `address_count`, `not_in_inventory_count`, `no_scope_count`는 조회 대역, 원장 IP 수, 원장에 없는 주소 수, 필수 범위가 없는 원장 IP 수다. `before_incomplete_count`와 `after_incomplete_count`는 반입 전후 수집 불완전 IP 수다. 필수 범위가 없는 IP는 두 수에 모두 포함하고 원장에 없는 주소는 제외한다.
- `newly_covered_count`와 `newly_incomplete_count`는 수집 보류가 풀리거나 새로 생길 IP 수다. 각각 `newly_covered_ranges`, `newly_incomplete_ranges`에 `first_ip`부터 `last_ip`까지 양 끝을 포함한 구간을 IP 순으로 표시한다. 실제로 연속되고 필수 범위 조합이 같은 주소만 묶는다. 변화가 없으면 두 숫자는 0, 목록은 빈 배열이다.
- 예를 들어 원장 256개가 있는 `/24` 안에 `/32` 한 곳의 별도 장애가 남았다면 `/24` 정상화로 255개만 복구된다. 반대로 `/24`에 새 장애가 생겨도 이미 보류 중인 `/32`는 새로 세지 않는다. 수집 공백이 줄어도 판정이 그대로일 수 있으며 **수집 요건 충족은 할당 승인이나 미관측을 뜻하지 않는다**.
- `--preview-at` 누락, 대역 중복, 정규 IPv4 `/24`~`/32` 형식 또는 관리 대역 위반은 `INVALID_INPUT`이다. 등록 범위와 겹치지 않으면 `OUT_OF_SCOPE`다. 격리 예상 행이 있으면 원장을 조회하지 않고 기존과 똑같이 `coverage_preview: null`로 종료 2다.
- 정상 파일의 경우 빈 원장은 `EMPTY_BLOCK`, 대역에 원장이 있어도 검사 범위가 적용되는 IP가 없으면 `OUT_OF_SCOPE`다. 원장에 적용되는 필수 범위가 32개를 넘으면 `TOO_MANY_SCOPES`, 등록 이력이 빠지면 `UNKNOWN_SCOPE`다. 오류 시 부분 예측 없이 종료 1이다. 실제 반입 뒤에는 같은 시각의 `block-coverage --vrf west-hq --cidr 10.10.32.0/24 --as-of 2026-12-17T15:00:00.000001Z`로 대조한다.

#### 수집 판정과 관측 상태 변화 구분하기

수집이 복구되는 IP가 255개여도 255개 모두 미관측으로 바뀌는 것은 아니다. 대역과 관측 이력 조회 승인을 받았다면 구간 파일 검사에 `--activity`를 추가한다. 예를 들어 255개 중 2개가 이미 관측됐다면 253개만 `UNKNOWN`에서 `QUIET`로 바뀌고 2개는 `SEEN`을 유지한다.

```sh
python -m ops.observations inspect-coverage --scope branch-32 \
  --preview-at 2026-12-17T15:00:00.000001Z --impact-cidr 10.10.32.0/24 --activity coverage.jsonl
```

`coverage_preview.block.activity`는 기존 변화 구간에 속한 IP만 센다. 같은 VRF의 모든 원천에서 기준 시각과 그 720시간 전을 양 끝으로 포함해 관측 이력을 대조한다. 구간 파일은 관측을 추가하거나 지우지 않는다.

| 수집 판정 변화 | 관측이 없어 상태도 바뀜 | 관측이 있어 `SEEN` 유지 | 두 수의 합 |
|---|---|---|---|
| 수집 복구 | `unknown_to_quiet_count` | `seen_newly_covered_count` | `newly_covered_count` |
| 수집 불완전 발생 | `quiet_to_unknown_count` | `seen_newly_incomplete_count` | `newly_incomplete_count` |

다른 필수 범위의 장애가 남는 IP, 필수 범위가 없는 IP, 원장에 없는 주소는 네 수에 포함하지 않는다. 수집 판정이 그대로면 모두 0이다. 기존 IP 구간에 관측 여부를 표시하거나 이벤트 ID·다른 원천 이름을 추가하지 않는다. 단, `/32`처럼 대상이 하나이면 집계만으로도 해당 IP의 관측 여부를 알 수 있다.

`--preview-at`과 `--impact-cidr` 중 하나라도 생략하면 `INVALID_INPUT`으로 종료 1이다. `--faults`와 함께 쓸 수 있다. 격리 예상 시에는 이력 조회 없이 `coverage_preview: null`인 JSON과 종료 2를 반환한다. 옵션 값 누락 등 구문 오류는 JSON 없이 표준 오류로만 안내하고 종료 2다. `QUIET`는 미사용이나 할당 승인을 의미하지 않는다.

#### 검토한 구간 파일 반입하기

원천과 구간을 확인한 뒤 `REVIEWED_COVERAGE_SHA256`에 **구간 검사 결과**의 `sha256`을 설정한다. 이벤트 파일의 해시를 재사용하지 않는다.

```sh
python -m ops.observations coverage --ticket NOC-34 --scope branch-32 \
  --expect-sha256 "${REVIEWED_COVERAGE_SHA256:?구간 검사 결과의 sha256을 먼저 설정하세요}" coverage.jsonl
```

미리 보기는 예약이 아니다. 다른 작업자가 반입하면 결과가 달라질 수 있다. 실제 반입 후 `python -m ops.observations scope-status --scope branch-32 --gaps --as-of 2026-12-17T15:00:00.000001Z`처럼 미리 본 시각으로 다시 대조하고 현재 상태도 별도로 확인한다.

장애 복구 시 지연된 이벤트를 원래 관측 시각과 ID로 재생하고 반입 결과를 대조한다. 같은 이벤트나 과거 완료 파일을 다시 넣어도 장애는 해제되지 않는다. 실제 복구 구간이 확인되면 더 늦은 완료 시각의 구간 파일을 새로 검사·반입하고 주소 탐색에서 갱신된 수집 상태와 관측 기록을 함께 확인한다.

UTF-8 JSONL, 한 파일 최대 8 MiB·10,000행, 줄바꿈을 제외하고 행당 4,096바이트다. 빈 파일은 거절한다. 시간은 초와 시간대(`Z` 또는 `±hh:mm`)를 포함하며 소수 초는 최대 6자리다. [파일 검증과 장애 구간 처리](../connectors/README.md)를 적용하되, **전용 DB의 구간 행에는 `scope_id`가 필수**다.

| 파일 | 필드와 주의점 |
|---|---|
| 이벤트 | `vrf`, `source`, `event_id`, `ip`, `observed_at`. 선택 필드 `scope_id`, `evidence_type`, `schema_version`은 등록값 및 버전 1과 일치해야 한다. 원천별 이벤트 ID를 재사용하지 않는다. 동일 내용 재전송은 중복으로 센다. |
| 구간 | `scope_id`, `start_at`, `end_at`, `completed_at`, `quality`, `reason`. 시작 ≤ 종료 ≤ 완료 ≤ 수신. `COMPLETE`와 `OK` 조합만 정상이다. `OUTAGE`, `DELAYED`, `SAMPLED`, `INVALID`에는 실제 장애 사유 코드를 쓴다. |

실제 `events`·`coverage` 반입의 종료 코드 0은 정상, 1은 작업 실패, 2와 JSON 결과는 격리가 있는 커밋이다(인자 오류도 2이나 결과 JSON이 없다). `accepted`, `duplicate`, `quarantined`를 확인한다. 격리된 행이 있으면 같은 파일의 유효 행과 격리 기록이 함께 남는다. 장애 시 누락 이벤트 재생과 원천 대조를 마친 후에만 해당 구간 전체를 덮는 **더 늦은 완료 보고**를 반입한다. 과거 완료 보고를 반복해도 복구되지 않는다.

### 반입 결과를 받지 못한 경우

파일을 다시 넣기 전에 `batch-status`로 커밋된 반입 기록을 대조한다. 반입할 때 사용한 **같은 주 DB와 개인 DB 로그인 역할**에서 원래 티켓·범위·파일 종류와 등록 후 검사에서 기록한 `sha256`을 지정한다. 등록 전 표본이나 지금 경로에 있는 다른 파일의 해시를 쓰지 않는다. 파일 자체는 필요 없으며 이 명령은 재반입하지 않는다.

```sh
python -m ops.observations batch-status --ticket NOC-33 --scope branch-32 \
  --kind events --sha256 "${REVIEWED_SHA256:?검토한 이벤트 파일의 sha256을 지정하세요}"
python -m ops.observations batch-status --ticket NOC-34 --scope branch-32 \
  --kind coverage --sha256 "${REVIEWED_COVERAGE_SHA256:?검토한 구간 파일의 sha256을 지정하세요}"
```

| 결과 | 해석과 다음 조치 |
|---|---|
| 종료 0, `ONE_MATCH` | 일치하는 감사 기록이 한 건이고 격리 0건이다. `duplicate`만 있는 경우도 포함한다. 작업 시각·건수를 확인한다. 수집이 완전하거나 장애가 해소됐다는 뜻은 아니다. |
| 종료 2, `ONE_MATCH` | 격리가 있는 반입도 커밋된다. `quarantined`와 격리 내역을 확인한다. |
| 종료 2, `NO_MATCH` | 이 스냅샷에서 보이는 일치 기록이 없다. 조건 불일치나 진행 중인 작업일 수 있다. 실패나 롤백의 증거가 아니므로 작업 종료와 조회 조건을 확인하고 다시 조회한다. |
| 종료 2, `MULTIPLE_MATCHES` | 같은 조건으로 여러 번 커밋됐다. 감사 번호별로 대조하고 건수를 합산하지 않는다. |
| JSON 없음 | 종료 1은 검사 실패, 종료 2는 인자 오류다. |

`receipts`는 `audit_id`가 큰 순서로 최대 10건이다. `more=true`이면 나머지 건은 감사 원장에서 확인한다. `recorded_at`은 UTC 감사 기록 시각이고, `accepted`, `duplicate`, `quarantined`는 해당 반입의 행 수다. 감사 번호나 기록 시각은 커밋 순서를 보장하지 않는다. 티켓은 중복 실행을 막는 키가 아니다. 같은 조건을 재사용하면 한 건이 조회돼도 이번 시도의 결과인지 특정할 수 없다. 조회 결과만으로 자동 재실행하지 않는다.

### 반입 후 범위별 수집 상태와 복구 확인

`inspect-coverage`는 파일을 검사한다. **`scope-status`는 이미 반입된 구간으로 기준 시각의 수집 상태를 판정한다.** 기본값은 DB의 현재 시각이다. 티켓이나 파일 없이 전용 DB에서 실행하며 집계 발행을 기다릴 필요가 없다. 수집기나 장비에 접속하지 않고, 새 구간이나 감사 기록을 남기지 않는다.

```sh
python -m ops.observations scope-status --scope branch-32
```

먼저 `scope_id`, `source`, `vrf`, `cidr`, `evidence_type`을 확인한다. 결과는 등록 이력이 있는 **필수 범위 하나**의 읽기 전용 스냅샷이다. `scope-status`에 `--scope`를 두 번 이상 넣으면 마지막 값을 선택하지 않고 `INVALID_INPUT`으로 종료 1이다. `window_start`부터 DB 기준 시각 `as_of`까지 UTC 기준 720시간을 양끝 포함해 검사한다. 조회 중 커밋된 보고는 다시 조회해야 반영된다.

| 결과 | 다음 조치 |
|---|---|
| 종료 0, `covered=true`, `coverage_reason=null` | 해당 범위의 수집 요건을 충족한다. 같은 주소의 다른 필수 범위, 실제 사용 기록, 할당 가능 여부는 별도다. 주소 탐색에서 새로고침한다. |
| 종료 2, `covered=false`, `COVERAGE_GAP` | 완료 보고가 없거나 구간이 이어지지 않는다. 내부 공백에는 전송 지연 허용치를 적용하지 않는다. |
| 종료 2, `covered=false`, `STALE` | 마지막 완료 구간의 종료 시각에서 `freshness_seconds`를 초과했다. 수집·전송 지연을 확인한다. |
| 종료 2, `covered=false`, `OUTAGE`·`DELAYED`·`SAMPLED`·`INVALID` | 미복구 보고가 공백·지연보다 우선한다. 지연 이벤트와 격리 내역을 대조하고 실제 복구가 확인된 구간을 반입한 뒤 다시 조회한다. |
| 결과 JSON 없음 | 종료 1은 작업 실패, 종료 2는 명령 인자 오류다. `UNKNOWN_SCOPE`이면 ID와 등록 이력을 확인한다. |

`last_complete_end`는 검사 기간과 겹치는 `COMPLETE` 구간 중 가장 늦은 종료 시각이다. 없으면 `null`이며, 값이 최근이어도 공백이나 장애가 남을 수 있다. `fault`는 미복구 보고 중 완료 시각이 가장 늦은 한 건의 원래 `start_at`, `end_at`, `completed_at`이다. 남은 공백만을 잘라낸 구간이 아니다. 같은 범위에서 그 보고보다 **더 늦게 완료**된 정상 구간들이 검사 기간과 겹치는 장애 부분을 모두 덮어야 해소된다. 한 건을 복구한 후 다른 장애가 드러날 수 있다. 미복구 보고가 없으면 `fault=null`이다.

#### 복구 후에도 보류된다면

```sh
python -m ops.observations scope-status --scope branch-32 --gaps
```

`--gaps`는 같은 읽기 전용 스냅샷과 `as_of`로 **기준 시각의 보류 원인**을 설명한다. 기존 조회 권한과 종료 코드는 같다. 옵션을 생략하면 `gaps`, `gaps_more`는 출력하지 않는다.

- `fault`가 있으면 그 장애 **한 건**에서 최근 720시간에 해당하는 부분만 본다. 같은 범위에서 장애보다 늦게 완료된 `COMPLETE` 구간들을 제외한 나머지가 `gaps`다. 이전 완료 보고나 지연 이벤트만 다시 넣어서는 장애가 해소되지 않는다.
- `fault`가 없으면 완료 보고로 덮이지 않은 구간을 표시한다. 전송 지연 허용치 이내인 마지막 지연은 제외하지만 내부 공백은 제외하지 않는다. 지연 한도를 넘기면 마지막 완료 구간의 끝 직후부터 `as_of`까지 전부 확인한다. 완료 보고가 전혀 없으면 검사 기간 전체가 표시된다. 수집 요건을 충족하면 `gaps=[]`다.
- 각 구간의 `start_at`, `end_at`은 UTC다. `start_inclusive`, `end_inclusive`가 `true`이면 해당 시각이 포함된다. 예를 들어 10시부터 12시까지의 장애에서 11시까지 복구했다면 남은 구간은 11시 **제외**, 12시 **포함**이다. 양 끝이 같은 단일 시점이나 1µs 차이의 열린 공백도 반올림하지 않는다.
- 시작 시각이 빠른 순으로 최대 32개를 표시한다. `gaps_more=true`이면 같은 원인에 표시되지 않은 구간이 더 있다. `false`여도 다른 장애나 공백이 남을 수 있다. 판정과 구간이 모순되면 `GAP_CHECK_FAILED`로 종료 1이며 부분 결과는 출력하지 않는다.

이 결과는 원천 담당자와 **대조할 시간대**이지 반입용 완료 보고가 아니다. 원천에서 확인한 지연 이벤트와 실제 복구 구간만 반입하고 다시 조회한다. 양끝을 포함하는 보고가 공백을 덮도록 확인하되, 경계 시각을 임의로 더하거나 빼지 않는다.

#### 같은 범위에서 장애가 겹쳤다면

```sh
python -m ops.observations scope-status --scope branch-32 --faults --gaps
```

`scope-status --faults`는 이미 반입된 장애를 보여 준다. `--as-of`와 함께 쓰면 지정 시각의 720시간 창을 기준으로 현재 DB의 근거를 대조한다. [파일 반입 전후 비교](#반입-후에도-남을-장애별-공백-확인하기)에서는 `inspect-coverage --preview-at`과 함께 쓴다. 기본 `fault`, `coverage_reason`, `covered`와 종료 코드는 변하지 않는다. `--faults`를 생략하면 다음 두 필드를 추가하지 않는다.

- `faults`: 검사 기간에 일부라도 미복구 구간이 남은 장애를 `completed_at`이 늦은 순으로 최대 32개까지 표시한다. 동률이면 `quality`, `start_at`, `end_at` 오름차순이다. 이 네 값이 같으면 한 번만 표시하며 원문 사유는 읽지 않는다. 첫 항목이 기존 대표 장애다. 시각은 보고 원본의 UTC 값이다.
- `faults_more`: 미표시 장애가 더 있으면 `true`다. 복구 후 같은 기준 시각으로 다시 확인한다. `faults=[]`여도 정상 구간 누락이나 지연 한도 초과로 보류될 수 있으므로 `covered`를 확인한다.

`--gaps`를 함께 쓰면 각 항목에 해당 장애보다 **더 늦게 완료된** 정상 구간만 뺀 `gaps`와 `gaps_more`가 붙는다. 장애별로 최대 32개 구간이며, 맨 위 `gaps`는 여전히 대표 원인 하나에 대한 설명이다. 서로 겹칠 수 있으므로 구간 길이를 더하지 않는다. 예를 들어 기존 장애의 중간에 지연 보고가 추가되고 그 부분만 복구됐다면 지연 보고는 목록에서 사라져도 기존 장애의 앞뒤 두 구간은 남는다.

### 필수 원천 교체 전 비교

`inspect-replacement`는 같은 VRF에 **이미 등록된 서로 다른 필수 범위 두 개**를 비교한다. 등록 전 표본 검사에는 `inspect-source`를 쓴다. 비교만 하려고 새 범위를 등록하지 않는다. 등록 즉시 필수 요건이 추가되며 이 명령은 어느 쪽도 중단·교체·승인하지 않는다.

아래는 `west-hq`의 기존 `branch-32`와 후보 `host-9`를 비교하는 합성 예다. 두 대역 전체에 대한 조회 승인을 먼저 확인한다.

```sh
python -m ops.observations inspect-replacement --vrf west-hq \
  --old-scope branch-32 --new-scope host-9 --as-of 2025-11-02T14:30:00.123456+09:00
```

1. `overlap`에서 신규 대역이 기존과 동일한지(`SAME`), 더 좁은지(`NARROWER`), 더 넓은지(`WIDER`), 겹치지 않는지(`DISJOINT`) 확인한다. `cidr`은 교집합이며 겹치지 않으면 `null`이다. `shared_count`, `old_only_count`, `new_only_count`는 **현재 원장에 있는** 공통·기존 전용·신규 전용 IP 수다. `/24`의 256개 주소 중 `/32` 하나만 새 범위에 들어가면 각각 1·255·0이다. 수집이 복구돼도 이 차이는 남는다.
2. `old`와 `new`는 각각 같은 시각의 `scope-status --faults --gaps` 결과에서 `operation`만 뺀 값이다. 한 읽기 전용 스냅샷에서 `window_start`부터 `as_of`까지 720시간을 독립적으로 판정한다. `--as-of`를 생략하면 첫 판정의 DB 시각을 양쪽에 쓴다. 과거 시각을 주면 **현재 DB에 들어 있는 근거**로 그때를 다시 판정하므로 나중에 받은 복구 보고가 반영될 수 있다. 실제 교체 시각이나 당시 DB 복원이 아니다.
3. `covered`, `coverage_reason`, `last_complete_end`와 [미복구 장애별 공백](#같은-범위에서-장애가-겹쳤다면)을 대조한다. 각 범위별 장애 32건, 장애별 구간 32개까지이며 `faults_more`, `gaps_more`를 확인한다. 서로 겹치는 구간을 더하거나 신규 원천의 완료 보고를 기존 원천의 복구로 쓰지 않는다.

`REVIEW`(종료 2)는 `review_reasons`에 해당하는 항목을 모두 표시한다. 대역 차이(`CIDR_CHANGED`), 공통 원장 주소 없음(`NO_SHARED_ADDRESS`), 증거 종류·지연 허용치 차이(`EVIDENCE_TYPE_CHANGED`, `FRESHNESS_CHANGED`), 기존·신규 수집 미충족(`OLD_INCOMPLETE`, `NEW_INCOMPLETE`) 순이다. `ALIGNED`(종료 0)는 이 차이와 공백이 없다는 뜻이다. 원천 ID 자체가 달라도 가능하며 **교체나 할당을 허용한다는 뜻이 아니다.** 다른 필수 범위와 사용 이력은 별도로 확인한다.

중복 인자·동일 범위 ID·잘못된 식별자나 시각은 `INVALID_INPUT`이다. 미등록·등록 감사 누락·필수가 아닌 범위·다른 VRF·관리망 밖 범위·유효하지 않은 원천 ID는 `UNKNOWN_SCOPE`다. 실패 시 종료 1로 한쪽 결과도 출력하지 않는다. 필수 인자 누락 등 구문 오류는 JSON 없이 종료 2다. 티켓·파일은 필요 없으며 범위, 관측, 감사, 집계는 바뀌지 않는다.

### 필수 원천 교체 모의 승인

**격리 합성 DB에서만 검증한 선택 기능**이다. 운영 원천의 교체 기준과 담당자 승인은 별도다. 기본 설치, `install`, 실습, 파일럿에는 포함하지 않는다. 전용 계정(016), 관측 감사(017), [공통 원장](Account-Login.md#기존-원장-갱신)(032까지)을 갖춘 별도 시험 원장에서 반입·조회·발행·승인 작업을 멈추고 [추가 권한](#감사와-권한)을 준비한다. 함수 소유자가 `db/025_scope_replacement.sql` 다음에 `db/027_replacement_network.sql`을 각각 한 번 적용한다. 기존 025 설치 원장은 025를 다시 실행하지 말고 026 적용 후 027로 교체 검사를 갱신한다. 각 파일은 독립된 트랜잭션이다. 설치 자체는 원천을 중단하거나 기존 교체 기록을 바꾸지 않는다.

대상은 **이미 등록 감사가 있는 서로 다른 필수 범위**다. 같은 VRF·CIDR·증거 종류·허용 지연이어야 하며 관리망의 부서 배정 대역에 있고 원장 주소가 있어야 한다. 예를 들어 위의 `/24`와 `/32`는 교체할 수 없다. 선택 원천의 승격, 등록 전 원천의 예약 활성화, 후속 원천 없는 중단, 과거·미래 시각 지정은 지원하지 않는다.

1. 각 원천의 누락과 복구 근거를 `inspect-replacement`로 확인한다. `ALIGNED`는 승인이 아니다. 아래 예시는 같은 `/24`의 `branch-32`와 `branch-next`를 사용한다.
2. 신청자는 `python -m ops.observations request-replacement --vrf west-hq --old-scope branch-32 --new-scope branch-next --ticket NOC-101`을 실행한다. `PENDING`과 `request_id`, `requested_at`을 확인한다. 아직 원장 판정은 바뀌지 않는다.
3. 다른 담당자가 **별도 DB 로그인**으로 신청 내용과 승인 근거를 대조한 후, 신청 시각부터 15분이 되기 전에 `python -m ops.observations approve-replacement --vrf west-hq --old-scope branch-32 --new-scope branch-next --request-id 신청UUID --ticket NOC-102`를 실행한다. `신청UUID`는 발급된 소문자 UUID로 바꾼다. `SET ROLE`은 다른 로그인이 아니다. 잠금을 얻은 뒤 범위·신청·신청자 권한과 후속 원천의 720시간 충족을 다시 검사한다. 승인 시각은 DB가 정한다. 이전 원천의 미복구 공백이 있어도 교체할 수 있지만, 해당 주소는 계속 보류된다.
4. `APPLIED`와 `effective_at`을 확인한다. 승인 뒤에는 주소·대역을 다시 조회하고 발행본이 필요하면 별도로 발행한다. 기존 발행본·등록·관측·격리·감사 기록은 덮어쓰지 않는다. 응답이 유실되면 재시도 전에 신청자와 신청 티켓으로 `ipam.scope_replacement_request`를 찾아 `request_id`로 `ipam.scope_replacement`와 대조한다. 신청과 승인에는 각각 로그인·티켓·시각이 남는다. 두 명령 모두 결과 JSON에 티켓과 계정명은 출력하지 않는다.

성공은 종료 0이다. `REPLACEMENT_NOT_INSTALLED`(025 또는 027 미설치), `INCOMPATIBLE_SCOPES`(대상 불일치), `UNKNOWN_REQUEST`(신청 번호·대상 불일치), `SEPARATE_APPROVER_REQUIRED`(본인 승인), `REQUEST_EXPIRED_OR_REVOKED`(시간·신청 권한 재확인 실패), `SUCCESSOR_INCOMPLETE`(후속 원천 미충족), `REPLACEMENT_CONFLICT`(신청 티켓 재사용·중복 또는 경쟁 교체), `INVALID_INPUT`, `AUDIT_UNAVAILABLE` 또는 `OPERATION_FAILED`는 JSON 없이 종료 1이다. 필수 인자 누락 등 구문 오류는 종료 2다. 거절된 승인으로는 교체 이력이 생기지 않는다. 만료된 신청은 새 티켓으로 다시 검토한다.

**교체 시각 T와 직전 720시간**

- T 이전에는 두 범위 모두 필수였다. 후속 원천의 과거 의무도 지우지 않는다. T부터 기존 원천의 의무만 끝난다. 판정 시각이 S라면 기존 원천은 `[S−720시간, S]`와 `T 미만`의 교집합, 후속 원천은 창 전체를 검사한다. 다른 필수 범위는 그대로다. 등록 시각을 효력 시작 시각으로 해석하지 않는다.
- 기존 원천이 T 직전까지 전송 지연 허용치 안에 있었어도 T까지 덮지 못한 구간은 교체 후 내부 공백이다. 기존 원천의 T에서 시작한 장애는 제외하고, T를 가로지른 장애는 T 이전 부분만 검사한다. 장애는 그 부분을 덮는 **같은 원천의 더 늦은 완료 보고**로만 복구한다. 완료 시각을 임의로 연장하지 않는다. 실제 관측과 지연 재생은 보존하며 최근 관측이 있으면 수집 불완전과 `SEEN`이 공존할 수 있다.
- `T ≤ S < T+720시간`이면 기존 범위의 상세에 `required_until_exclusive`로 T를 표시한다. `--gaps`는 T를 포함하지 않으며 원본 장애 시각은 그대로다. `S = T+720시간`부터 기존 범위를 필수 목록과 32개 진단 상한에서 제외한다. 그때부터 해당 ID의 `scope-status`는 `SCOPE_INACTIVE`로 종료 1이다. 교체 전 비교는 T부터 종료된 범위를 대상으로 실행할 수 없다. 과거 시각은 `--as-of`로 다시 확인한다.
- 의무가 끝나도 등록 CIDR 안의 관측 이벤트는 검사·반입할 수 있다. 만료 후 `inspect-events --activity-cidr`와 `inspect-replay`는 현재 필요한 범위로 수집 상태를 계산한다. 기존 원천의 완료 보고만으로는 이때의 판정이 바뀌지 않는다. 해당 원천의 구간 판정을 직접 요청하는 `inspect-coverage --preview-at`와 `inspect-replay --faults`는 `SCOPE_INACTIVE`다. 이력 조회에서는 T부터 시작한 기존 원천의 수집 보고로 전환 시점을 추가하지 않는다.

### 한 범위가 정상인데 특정 IP에서 수집 공백이 보인다면

운영자는 주소 탐색에서 확인한 VRF와 IPv4 주소 하나를 지정한다. CIDR 대신 원장에 등록된 주소를 입력한다.

```sh
python -m ops.observations address-coverage --vrf west-hq --ip 10.10.32.9
python -m ops.observations address-coverage --vrf west-hq --ip 10.10.32.9 --gaps
```

예를 들어 `/24` 원천이 정상이더라도 `.9`에만 적용되는 필수 `/32` 원천이 중단되면 `.9`의 수집 요건은 충족되지 않는다. **더 좁은 범위가 상위 범위를 대체하지 않는다.** 같은 VRF에서 이 IP를 포함하는 모든 필수 범위를 한 읽기 전용 스냅샷과 같은 `as_of`로 판정한다. 선택 범위와 다른 VRF는 제외한다.

- `scopes`는 범위 ID 순이다. `covered=false`인 항목을 **모두** 확인한다. `source`, `cidr`, `evidence_type`으로 원천을 구분하고 `coverage_reason`, `last_complete_end`, `fault`를 위의 범위별 절차로 확인한다. 최상위 `coverage_reason`은 주소 조회와 같은 대표 사유 하나이며 장애의 심각도 순위가 아니다.
- `--gaps`를 붙이면 각 `scopes` 항목에 `gaps`와 `gaps_more`가 추가된다. 주소 전체의 구간을 합치지 않는다. 예를 들어 정상인 `/24`에는 빈 목록과 `false`가, 장애가 남은 `/32`에는 그 장애의 미복구 구간이 나온다. 범위별로 `scope-status --gaps`와 같은 기준을 적용해 이른 순으로 최대 32개씩 표시한다. `gaps_more=true`인 범위에는 표시되지 않은 구간이 더 있다.
- 범위 선택부터 구간 계산까지 같은 스냅샷을 사용한다. 어느 한 범위라도 미충족 판정과 달리 남은 구간이 없으면 `GAP_CHECK_FAILED`로 종료 1이며 JSON을 출력하지 않는다. 옵션을 생략하면 기존 출력 그대로이며, 옵션을 추가해도 권한과 판정 기준은 바뀌지 않는다.
- 종료 0은 모든 필수 범위의 수집 요건을 충족한 경우다. **주소가 미사용이거나 할당 가능하다는 뜻이 아니다.** 최근 관측과 원장 상태는 주소 탐색에서 별도로 확인한다. 종료 2와 JSON은 수집 요건 미충족이다. 필수 범위가 아예 없으면 `NO_SCOPE`와 빈 `scopes`를 반환한다.
- 원장에 없는 주소(`UNKNOWN_ADDRESS`), 등록 감사 이력이 없는 필수 범위(`UNKNOWN_SCOPE`), 필수 범위 32개 초과(`TOO_MANY_SCOPES`)는 일부 결과를 보여 주지 않고 종료 1로 중단한다. 이 경우 원장·등록 이력을 대조한다. 조회 한도에 맞추려고 필수 조건을 해제하지 않는다.

### 장애가 한 IP에만 있는지, 대역 전체에 걸쳤는지 확인하려면

전용 DB 운영자가 **조회 승인을 받은 대역 하나**를 지정한다. `block-coverage`는 선택한 VRF의 관리망 안의 정렬된 IPv4 CIDR(`/24`~`/32`)만 받는다. 포털에서 주소 하나를 전달받았다고 해서 주변 주소까지 조회하거나 결과를 공유할 권한이 생기는 것은 아니다. 이 명령은 웹 사용자의 권한·필터가 아니라 운영자의 DB 권한으로 실행한다.

HTTPS 계정 화면의 **IP 할당 대시보드 → 운영자에게 전달할 대역 조회 조건**은 선택한 `/24`의 현재 원장 256개를 모두 확인했고 수집이 불완전할 때만 나온다. **대역 조회 조건 복사**를 누르거나 복사가 차단되면 입력란에서 직접 복사한다. 자동 전송이나 명령 실행은 없다. 대역을 바꾸면 이전 복사가 뒤늦게 끝날 수 있다. 운영자는 전달받은 `--vrf`, `--cidr`, `--as-of` 값을 승인 범위와 대조한 뒤 사용한다. 받은 문자열 자체를 셸에서 실행하지 않는다.

아래 첫 명령은 현재 기준, 두 번째는 화면의 원장 조회 시각을 지정한 예다. 같은 시각으로 재조회해도 뒤늦게 들어온 복구 보고가 반영되므로, 포털에서 현재 상태를 확인하려면 **원장만 새로고침**을 누른다.

```sh
python -m ops.observations block-coverage --vrf west-hq --cidr 10.10.32.0/24 --gaps
python -m ops.observations block-coverage --vrf west-hq --cidr 10.10.32.0/24 --as-of 2026-12-17T15:00:00.000001Z --gaps
```

1. `address_count`는 현재 `address` 원장에 있는 IP 수다. `not_in_inventory_count`는 요청 대역에서 원장에 없는 수로, 정상이나 수집 불완전으로 세지 않는다. 원장이 비어 있으면 `EMPTY_BLOCK`으로 종료 1이다. 과거 시각을 지정해도 당시 관리 대상이나 할당 이력을 복원하지 않는다.
2. `incomplete_count`는 수집 요건을 충족하지 못한 원장 IP 수다. 그중 필수 범위가 전혀 없는 주소가 `no_scope_count`다. 두 수를 더하지 않는다. `covered=true`와 종료 0은 **원장에 있는 주소**가 모두 요건을 충족한다는 뜻이다. 하나라도 미충족이면 종료 2와 JSON을 반환한다. 종료 코드로 관측 여부나 할당 가능 여부를 판단하지 않는다.
3. `ranges`는 IP 순으로, 필수 범위 목록(`scope_ids`)이 같은 인접 주소만 묶는다. `first_ip`와 `last_ip`는 모두 포함한다. 원장에 없는 IP를 건너뛰어 연결하지 않는다. `NO_SCOPE`는 필수 범위가 없고, `INCOMPLETE`는 필수 범위 중 하나 이상이 미충족이며, `COVERED`는 모두 충족한 경우다. 예를 들어 정상 `/24` 위에 `.9`만 필수 `/32` 장애가 있다면 `.9`만 `INCOMPLETE`다.
4. `scopes`에서 해당 `scope_ids`를 찾아 원천과 사유를 확인한다. 한 범위가 여러 주소에 걸쳐도 한 번만 판정하며 `--gaps`를 붙이면 위와 같은 시간 구간을 범위별로 표시한다. 필수 범위의 원래 `cidr`은 요청 대역보다 넓을 수 있지만 `ranges`에는 요청 대역의 원장 주소만 나온다.
5. 한 조회에서 원장 주소와 겹치는 서로 다른 필수 범위는 총 32개까지다. 초과하면 `TOO_MANY_SCOPES`, 등록 이력이 없거나 범위 식별자가 유효하지 않으면 `UNKNOWN_SCOPE`로 부분 결과 없이 종료 1이다. 필요하면 승인된 더 작은 대역으로 나누어 같은 `--as-of`를 사용하되, 명령마다 DB 스냅샷은 다르다. 중복 VRF·CIDR이나 잘못된 대상은 `INVALID_INPUT`으로 거부한다.

#### 반입 전후의 관측 상태를 원장과 대조하려면

대역과 관측 이력 조회 승인을 받은 운영자는 `--activity`를 붙인다. 파일 없이도 같은 VRF·대역·기준 시각으로 반입 전후에 각각 실행할 수 있다. 현재 상태는 `--as-of`를 빼고 조회한다.

```sh
python -m ops.observations block-coverage --vrf west-hq --cidr 10.10.32.0/24 \
  --as-of 2026-12-17T15:00:00.000001Z --activity
```

결과의 `activity`는 수집 판정과 같은 읽기 전용 스냅샷과 기준 시각을 사용한다. `window_start`부터 `as_of`까지 720시간 동안 양 끝을 포함해 어느 원천에서든 관측된 원장 IP는 한 번만 센다.

- `seen_count`는 관측된 IP 수다. 이 중 수집이 불완전한 IP 수가 `seen_incomplete_count`다. 수집 장애가 있거나 필수 범위가 없어도 관측은 유효하다.
- 관측되지 않은 IP는 수집 요건을 충족하면 `quiet_count`, 아니면 `unknown_count`에 포함한다. `seen_count + quiet_count + unknown_count`는 `address_count`와, `unknown_count + seen_incomplete_count`는 `incomplete_count`와 같다. 원장에 없는 주소는 제외한다.
- 이벤트 파일은 [대역별 미리보기](#대역별-관측-상태-변화-확인하기)의 `activity_preview.block.before`와 `after`를 각각 반입 전후의 `activity`와 비교한다. 구간 파일의 [관측 상태 변화](#수집-판정과-관측-상태-변화-구분하기)는 **변화량**이다. 예를 들어 255개가 복구되고 그중 2개가 이미 관측됐다면 `seen_count`는 그대로이고 `seen_incomplete_count`는 2 감소한다. `unknown_count`는 253 감소하고 `quiet_count`는 253 증가한다.
- `--impact`나 복구 계획과 함께 사용해도 `activity`는 가정이 아닌 실제 원장 집계다. `covered`와 종료 코드는 수집 요건만 따른다. `ranges`에는 개별 관측 여부를 추가하지 않는다. 다만 `/32`이거나 더 큰 대역에서도 수집 정상 또는 불완전인 IP가 하나뿐이면 집계로 해당 IP의 관측 여부를 알 수 있다.

명령 사이에 다른 반입이나 정책 변경이 있으면 같은 기준 시각의 결과도 달라질 수 있다. 집계 일치만으로 특정 파일 반입을 증명할 수 없다. 반입 여부는 감사 기록과 `batch-status`로 확인한다.

#### 어떤 범위를 먼저 복구할지 정하려면

```sh
python -m ops.observations block-coverage --vrf west-hq --cidr 10.10.32.0/24 --impact --gaps
```

`--impact`는 `block-coverage`의 기존 결과에 `impact`만 추가한다. 대시보드에서 전달받은 `--as-of`와 함께 쓸 수 있다. 같은 스냅샷에서 이미 판정한 범위를 사용하므로 추가 DB 조회나 쓰기는 없다. 기준 시각과 나머지 범위의 상태가 그대로일 때 **해당 범위의 수집 요건을 완전히 충족**하면 몇 개 IP의 수집 보류가 풀리는지 보여 준다. 대표 장애 한 건만 해소하면 된다는 뜻은 아니다.

- `single_scope_count`는 미충족 필수 범위가 하나뿐인 원장 IP 수, `multi_scope_count`는 둘 이상인 IP 수다. 두 수에 기존 `no_scope_count`를 더하면 `incomplete_count`다. 필수 범위가 없는 IP는 등록 정책을 별도로 점검한다. 원장에 없는 주소는 세지 않는다.
- `by_scope`에는 미충족 범위만 나온다. `sole_count`는 이 범위만 복구하면 보류가 풀릴 IP 수, `affected_count`는 다른 범위도 함께 복구해야 하는 IP까지 포함한 수다. `sole_count`가 큰 범위부터 표시한다. 동률이면 `affected_count` 내림차순, 그 값도 같으면 `scope_id` 오름차순이다. 같은 IP가 여러 범위에 포함될 수 있으므로 `affected_count`는 합산하지 않는다.
- `shared_groups`는 여러 범위를 함께 복구해야 하는 IP를 미충족 `scope_ids` 조합별로 한 번씩 센다. `address_count` 내림차순, 동률이면 ID 목록 오름차순이다. 해당 주소를 찾으려면 `ranges`의 필수 범위 중 `scopes`에서 `covered=false`인 ID만 골라 조합과 비교한다.

예를 들어 원장에 IP 256개가 등록된 `/24`와 그 안의 한 `/32`에서 동시에 수집이 중단됐다면 `/24`만 복구해도 255개의 수집 보류가 풀린다. 나머지 1개는 두 범위를 모두 복구해야 한다. 복구 후 같은 시각으로 재조회해 남은 범위를 확인한다. 이 수치는 할당 가능 수나 실제 사용 여부가 아니다.

#### 복구할 수 있는 범위 수가 제한된 경우

```sh
python -m ops.observations block-coverage --vrf west-hq --cidr 10.10.32.0/24 --repair-budget 2 --impact
```

`--repair-budget N`은 필수 범위를 최대 N개까지 완전히 복구할 때 수집 보류가 풀리는 원장 IP 수가 가장 큰 조합을 찾는다. 예를 들어 서로 다른 두 범위가 각 2개 IP를 단독으로 막고, 다른 두 범위가 같은 8개 IP를 함께 막고 있다면 `--impact`의 상위 두 범위로는 4개만 풀린다. `--repair-budget 2`는 함께 복구해야 하는 두 범위를 골라 8개를 풀 수 있다고 표시한다.

- `recovery_plan.budget`은 입력한 상한, `scope_ids`는 선택한 범위 ID 목록이다. 신규 충족 IP 수(`newly_covered_count`)가 같으면 더 적은 범위를 고르고, 개수도 같으면 ID 오름차순 목록을 사전순으로 비교해 앞선 조합을 고른다. **목록 순서는 작업 순서가 아니다.** 시간·비용이나 장애 중요도는 고려하지 않는다.
- `remaining_incomplete_count`는 선택한 범위를 모두 복구한 뒤에도 보류될 IP 수다. 필수 범위가 없는 `NO_SCOPE`도 여기에 남는다. 이미 정상인 IP나 원장 밖 IP는 복구 효과에 포함하지 않는다. 한도 안에서 단 한 개도 풀리지 않으면 `scope_ids`는 빈 목록이다. 이때 실제 `covered`와 `incomplete_count`를 확인한다.
- N은 `1`부터 `32`까지의 숫자를 부호·앞자리 0 없이 한 번만 지정한다. 범위 밖 값, 잘못된 숫자, 중복 지정은 `INVALID_INPUT`으로 종료 1이다. 옵션은 `block-coverage` 전용이며 `--impact`, `--gaps`, `--as-of` 없이도 사용할 수 있다.

직접 정한 순서와 비교하려면 같은 명령에 `--assume-recovered`를 추가한다. 두 결과는 같은 실제 판정에서 각각 계산하며, 가정한 범위를 먼저 복구하고 N개를 더 고르는 것이 아니다. 추가 DB 조회나 쓰기는 없고, 실제 판정과 종료 코드는 바뀌지 않는다. 복구를 마친 뒤에는 같은 `--as-of`로 다시 조회해 확인한다.

#### 목표 IP 수에 필요한 최소 복구 범위

```sh
python -m ops.observations block-coverage --vrf west-hq --cidr 10.10.32.0/24 --repair-target 255
```

`--repair-target N`은 **이미 정상인 IP를 포함해 원장 IP가 총 N개 이상 수집 요건을 충족**하려면 어떤 범위를 복구해야 하는지 보여 준다. 원장에 256개 IP가 있고 `/24` 전체와 그 안의 `/32` 한 곳만 동시에 미충족이라면 255개를 목표로 할 때는 `/24` 하나, 256개를 목표로 할 때는 두 범위가 모두 필요하다.

`recovery_target`에서 목표(`target`), 현재 충족 수(`current_covered_count`), 모든 미충족 필수 범위를 복구했을 때의 최대 충족 수(`maximum_covered_count`)를 확인한다. 최대치는 `address_count - no_scope_count`다. 원장에 없는 IP나 필수 범위가 없는 IP를 복구 효과에 넣지 않는다.

| `status` | 최소 복구 범위 수(`minimum_scope_count`)와 선택한 `scope_ids` | 복구 후 총 충족 수(`projected_covered_count`) |
|---|---|---|
| `ALREADY_MET` | 이미 달성했다. 0개, 빈 목록 | 현재 충족 수 |
| `REACHABLE` | 목표 이상이 되는 최소 개수와 해당 ID 목록 | 같은 개수로 가장 많이 충족하는 수. 목표보다 클 수 있다. |
| `UNREACHABLE` | 현재 원장·등록 범위로는 불가능하다. `null`, 빈 목록 | `null` |

범위 수와 효과까지 같으면 ID 오름차순 목록을 사전순으로 비교해 앞선 조합을 고른다. 작업 순서나 할당 가능 여부를 뜻하지 않는다. `--repair-budget`과 `--assume-recovered`를 함께 지정해도 목표 계산은 같은 실제 판정에서 독립적으로 시작한다. 예산보다 많은 범위가 필요할 수도 있다. 추가 DB 조회나 쓰기는 없다.

N은 `1`~`256` 사이의 정수를 부호·앞자리 0 없이 한 번만 지정한다. 중복·형식 오류·한도 초과는 `INVALID_INPUT`으로 종료 1이다. 이 범위 안이라면 원장 IP 수보다 큰 목표도 `UNREACHABLE`로 표시한다. **종료 코드는 목표가 아니라 실제 대역 판정**에 따른다. 일부 IP가 미충족이면 목표를 이미 달성해도 종료 2이며, 원장 IP가 모두 정상이면 목표가 불가능해도 종료 0이다.

#### 복구 순서별 효과 미리 보기

```sh
python -m ops.observations block-coverage --vrf west-hq --cidr 10.10.32.0/24 --impact \
  --assume-recovered branch-32 --assume-recovered host-9
```

각 범위의 수집 요건을 입력 순서대로 완전히 충족한다고 가정한다. 위 예에서 `branch-32`는 256개 IP가 모두 원장에 등록된 `/24`이고, `host-9`는 그 안의 `10.10.32.9/32`다. 두 범위만 미충족이라면 먼저 255개, 다음에 1개 IP의 보류가 풀린다. 순서를 바꾸면 첫 단계는 0개, 다음 단계는 256개다. 같은 IP는 마지막 미충족 범위가 복구되는 단계에서만 센다.

- `recovery_preview.steps`에서 각 `scope_id`의 신규 충족 IP 수(`newly_covered_count`), 해당 구간(`newly_covered_ranges`, `first_ip`부터 `last_ip`까지 양 끝 포함), 남은 미충족 IP 수(`remaining_incomplete_count`)를 확인한다. 구간은 원래 `ranges`의 경계를 유지하며 원장에 없는 IP를 건너뛴다.
- `recovery_preview`의 같은 두 수는 전체 순서에 대한 합계와 잔여 수다. `NO_SCOPE`는 끝까지 미충족으로 남는다. `remaining_impact`는 복구 후 남을 미충족 조합을 다시 묶은 결과로, `--impact` 없이도 제공한다.
- `scopes`에서 `covered=false`인 서로 다른 범위 ID를 대소문자까지 맞춰 1~32개 지정한다. 중복·잘못된 ID 형식·개수 초과는 `INVALID_INPUT`, 이미 정상인 범위나 대상 원장 IP의 미충족 필수 범위가 아닌 ID는 `NOT_A_BLOCKER`로 거부한다. 두 경우 모두 부분 결과 없이 종료 1이다.

미리 보기는 같은 스냅샷을 사용하며 추가 조회나 쓰기가 없다. 기존 `covered`, `incomplete_count`, `--impact`, `--gaps`는 실제 판정이다. 예상 잔여 수가 0이어도 실제 수집이 불완전하면 종료 2이며, 할당 가능 여부도 바뀌지 않는다. 복구 후에는 `--assume-recovered`를 빼고 같은 `--as-of`로 다시 확인한다.

### 부서 검토 창의 IP를 같은 시각으로 점검하려면

HTTPS 계정 화면의 [부서별 주소 검토](Department-Planning.md#선택-대역의-수집-상태)에서 **수집 불완전 · 현재 원장 → 운영자에게 전달할 IP 조회 조건**을 펼친다. **점검할 IP**에서 한 주소를 선택한다. IP 상세를 열면 원장을 다시 읽지만, 이 선택은 검토 창에서 이미 읽은 시각을 그대로 사용한다. 부서명이나 `/24` 전체를 전달하지 않는다.

**조회 조건 복사**를 누르고 대상 IP와 시각을 확인한다. 복사가 차단되면 입력란에서 직접 복사한다. 선택을 바꾸거나 창을 닫아도 이미 시작한 복사는 뒤늦게 끝날 수 있다. 승인된 운영자는 아래 `address-coverage` 예시처럼 세 값을 확인해 사용한다. 수집 보고를 보완한 뒤 같은 시각으로 재검사하고, 검토 창에서는 **원장만 새로고침**으로 현재 상태를 확인한다.

### 포털의 과거 시점과 대조하려면

상태 이력에서 **이 시점으로 조회**를 누르고 과거 지도의 VRF·IP와 정확한 기준 시각을 사용한다. 이력 목록을 불러온 시각이나 초 단위 입력란의 값이 아니다.

1. 계정 전용 HTTPS 포털에서 수집이 불완전한 IP를 선택하고 **주소 상세 → 운영자에게 전달할 조회 조건**을 펼친다. 현재 지도와 과거 지도 모두 해당 주소를 조회한 서버 기준 시각을 사용한다. 화면의 KST와 조회 조건의 UTC(`Z`)는 같은 순간이다. HTTP 합성 체험에서는 표시하지 않는다.
2. **조회 조건 복사**를 누른다. 자동 복사가 허용되지 않으면 입력란에서 직접 복사한다. 복사를 시작한 뒤 주소를 바꾸면 이전 주소가 클립보드에 남을 수 있으므로 붙여넣은 값을 확인한다. 복사해도 명령 실행이나 자동 전송은 없다. 승인된 운영자에게만 전달한다.
3. 운영자는 전용 DB에서 `address-coverage`의 세 인자(`--vrf`, `--ip`, `--as-of`)와 값을 확인해 사용한다. 받은 문자열을 셸 명령으로 실행하지 않는다. `--gaps`를 직접 추가하면 모든 필수 범위의 미복구 구간을 한 번에 확인할 수 있다. 한 범위만 다시 확인하려면 `scope-status --gaps`에 그 `scope_id`와 같은 시각을 지정한다. 아래 두 예시는 같은 순간을 지정한다.

```sh
python -m ops.observations address-coverage --vrf west-hq --ip 10.10.32.4 --as-of 2026-12-17T15:00:00.000001Z --gaps
python -m ops.observations scope-status --scope branch-32 --gaps --as-of 2026-12-18T00:00:00.000001+09:00
```

- `--as-of`는 `scope-status`, `address-coverage`, `block-coverage`, `inspect-replacement`에서 한 번만 지정한다. 날짜와 시각은 `T`로 연결하고 초와 시간대(`Z` 또는 `±HH:MM`)를 포함한다. 소수 초는 최대 6자리다. 형식 오류·중복 지정·DB 트랜잭션 시작 이후의 미래 시각·720시간을 빼면 UTC 1년 이전이 되는 값은 `INVALID_INPUT`으로 종료 1이며 현재 시각으로 대체하지 않는다. 옵션에 값이 없는 등 명령 구문 오류는 종료 2이며 JSON이 없다.
- 출력 형식과 판정별 종료 코드는 기본 조회와 같다. `as_of`와 `window_start`는 UTC다. `--gaps`는 선택 시각까지의 공백만 반환하지만 `fault`와 `last_complete_end`는 원본 보고 시각을 유지하므로 선택 시각보다 늦을 수 있다.
- **현재 DB에서 확인할 수 있는 근거로 과거를 다시 계산한다.** 당시 DB의 복원이나 과거 승인 재현이 아니다. 현재 등록된 필수 범위를 적용하며 그 뒤 반입된 복구 보고도 반영한다. 명령마다 읽기 전용 스냅샷이 다르므로 중간에 반입이 있었다면 같은 시각으로 다시 대조한다. 원장 공백의 주소 상태나 관측 유무를 증명하지 않는다. 지금의 보류 여부는 `--as-of` 없이 다시 확인한다.

## 3. 신청자와 승인자: 첫 IP 할당

[1인 운영](Account-Login.md#1인-운영)에서도 아래 수집·보호 조건은 같다. `access`는 2~3번의 승인 요청과 계정 간 전달 대신 **영향 미리보기 → 직접 적용**으로 처리한다. 웹 계정의 1인 운영 권한이 DB의 관측 반입 권한을 부여하지는 않는다.

계정 포털의 주소 지도에서 **수집 불완전**은 조회 기준 시각 직전 30일의 수집 요건을 충족하지 못한 주소다. 필터와 권한을 적용한 조회 결과에서만 세며, 대상이 없으면 버튼이 보이지 않는다. **판정 불가**와 달리 최근 관측 기록이 있는 주소도 포함한다. 예를 들어 **수집 불완전 3개 · 관측 1개 포함**은 총 3개다.

**다음 IP →**를 누르면 주황색 점이 있는 다음 주소로 이동하고 마지막에서 처음으로 돌아온다. 할당·관측 색상과 미할당 관측의 빨간 테두리는 유지된다. **주소 상세 → 관측 근거 → 수집 점검**에서 대표 사유와 확인 사항을 읽는다. 과거 조회는 당시 기준의 판정이다. 지금도 문제가 있는지 확인하려면 현재로 복귀해 새로고침한다. 해결되지 않으면 운영자에게 VRF·IP·조회 기준 시각을 전달한다. 운영자는 `address-coverage --gaps`로 모든 필수 범위의 판정과 미복구 구간을 함께 대조한다.

1. **IP 자원 관리 → 부서 배정 대역 → IP 사용 등록**에서 지도를 연다. `/24`보다 큰 경우 조회할 `/24`를 고르고 **주소 탐색**을 누른다. 제한된 대역의 신청자는 권한이 있는 지도를 직접 열어도 된다. **검토 후보 → IP 선택** 또는 지도에서 주소를 고른다. `NO_SCOPE`는 필수 범위 미등록, `COVERAGE_GAP`은 구간 부족, `STALE`은 전송 지연 한도 초과다. 최근 관측·수집 공백·향후 예약·보호 또는 예정 구간이 있거나 보호 여부가 미확인이면 등록을 보류한다. 미관측만으로 안전한 주소라고 단정하지 않는다.
2. **이 IP 사용 등록**을 누른다. 작업이 **할당**인지, 고정된 사용 부서가 맞는지 확인하고 용도(서비스·장비명), 변경 사유, 티켓 번호를 입력한다. **영향 미리보기 → 승인 요청** 후 요청 ID를 다른 승인자에게 전달한다.
3. 승인자는 **요청 확인 · 승인**에서 ID를 조회하고 대상·부서·신청자·기한을 확인한다. 승인 직전 수집 장애나 새 관측이 발생하면 서버가 거절한다. 새 근거와 요청 내용을 확인하고, 만료나 변경이 있으면 다시 신청한다. 자기 승인은 불가능하다.
4. 신청자는 승인 적용 후 현재 지도를 새로고침하고 해당 주소 상세에서 **사용 등록됨**, 사용 부서 및 용도를 확인한다.

## 4. DB 운영자: 대시보드 발행

```sh
python -m ops.observations publish --ticket NOC-38
```

`publish`는 DB 시각으로 **모든 VRF**의 집계 한 세대를 발행한다. 개별 주소 승인은 원장에 즉시 반영되지만 [대시보드](Allocation-Dashboard.md)의 통계는 발행한 세대 기준이다. 화면을 새로고침해 기준 시각과 세대를 확인한다. 017 설치 후에는 기존 `projections.worker` CLI 대신 `publish` 또는 `schedule`을 사용한다. 밀집 원장은 둘 다 `--bulk`를 붙일 수 있다.

### 주기 발행과 상태 확인

발행용 DB 역할과 승인된 작업 티켓을 준비한다. **같은 쓰기 주 DB에 직접 연결**한다. 세션 잠금을 사용하므로 트랜잭션 풀이나 읽기 복제본은 사용하지 않는다. 이전 주기 작업을 멈춘 뒤 작업자 하나만 실행한다.

```sh
python -m ops.observations schedule --ticket NOC-AUTO --interval-seconds 60
```

- 포그라운드에서 즉시 한 번 실행하고 매 회차가 끝난 후 지정한 시간(정수 1~86,400초)을 기다린다. 밀린 회차를 몰아서 실행하지 않는다. **장비 수집·파일 반입·수집 구간 연장·브라우저 자동 새로고침은 하지 않는다.** 새 승인이 없어도 매번 전체 원장을 다시 계산해 새 관측과 수집·예약 만료를 반영한다. 실제 원장 규모로 실행 시간과 DB 부하를 측정해 간격을 정한다.
- 다른 `schedule`은 대기 중에도 `SCHEDULER_ACTIVE`로 거절된다. 수동 `publish`는 별도이며, 동시 발행은 DB의 집계 잠금으로 차단된다. 작업자는 회차마다 전용 프로필과 감사 원장을 확인하고 커밋 후에만 표준 출력에 `publish` JSON 한 줄을 남긴다. 출력과 오류를 계속 읽고 보관한다.
- 회차 중 잠금 경합(`55P03`)은 롤백 후 표준 오류에 `PUBLISH_BUSY`를 남기고 같은 간격으로 재시도한다. 3회 연속이면 `PUBLISH_BUSY_LIMIT`으로 종료한다. 프로필 불일치·감사 실패·연결 끊김 등 다른 실패는 감지하면 종료한다(종료 코드 1). 대기 중에는 DB를 조회하지 않으므로 연결이 끊겨도 다음 회차에야 알 수 있다. 작업자는 접속 제한 5초, SQL 문당 5분, 잠금 대기 5초를 설정한다. 전체 실행 시간의 상한은 아니다.
- Ctrl+C 또는 SIGTERM으로 중지한다. 진행 중인 회차는 마무리하고 다음 회차를 시작하지 않는다. DB 세션이 끝나면 잠금이 해제된다. 서비스 등록이나 자동 재시작은 하지 않는다. 재시작 전 아래 상태와 티켓별 감사 이력을 대조하고 경합·장애 원인을 해소한다. DB 전환 시 기존 작업자를 먼저 중지하고 새 주 DB에서 다시 실행한다.

별도 터미널에서 같은 DB를 읽기 전용으로 조회한다. 이 명령에는 티켓이 필요 없다. 프로필·발행 세대·미발행 건수는 같은 스냅샷을 읽는다. 조회 도중 커밋된 변경은 다음 조회에서 확인한다. 작업자 잠금은 별도로 조회 시점의 상태를 보여 준다.

```sh
python -m ops.observations status
```

| 필드 | 확인할 내용 |
|---|---|
| `generation`, `as_of`, `lag_seconds` | 마지막 커밋 세대, 기준 시각, DB 시각과의 차이(초, 내림). 첫 발행 전에는 셋 다 `null`이다. 음수면 DB 시계를 확인한다. |
| `scheduler_locked` | 조회 시점의 주기 작업자 잠금이다. `true`만으로 정상 동작을 보장하지 않는다. 간격과 처리 시간을 고려해 세대가 실제로 전진하는지 확인한다. |
| `pending`, `pending_more` | 전체 미발행 outbox 행 수를 1,024개까지 센다. 더 있으면 `pending_more=true`다. [집계 작업자](../projections/README.md)는 회차당 최대 1,024개를 처리한다. 잠긴 행이나 아직 발행 시각이 되지 않은 행도 대기에 포함된다. 0이어도 새 관측 반영이나 수집 완전성을 뜻하지 않는다. |

### 발행 지연과 CSV 대기 점검

**먼저 같은 주 DB에서 `status --diagnose`를 실행한다.** 기존 `status`의 여섯 필드를 유지하고 발행 시각, 대기열, 다음 확인 명령을 구분해 보여 준다. `--exports`는 전체 CSV 대기열을 조회하도록 승인받은 역할만 추가한다.

```sh
python -m ops.observations status --diagnose
python -m ops.observations status --diagnose --exports
```

| 신호 | 의미와 다음 확인 |
|---|---|
| `publication=UNPUBLISHED` | 커밋된 세대가 없다. 최초 발행 전인지, 주 DB와 프로필이 맞는지 확인한다. 빈 원장이라는 뜻은 아니다. |
| `CURRENT` | 마지막 성공 세대의 기준 시각(`as_of`)이 확인 시각(`checked_at`)보다 0~300초 전이다. 두 시각은 UTC이며 `as_of`는 커밋 완료 시각이 아니다. 잠금이 있어도 실제 세대 전진을 따로 확인한다. |
| `DELAYED` | `lag_limit_seconds`(300초)를 초과했다. 초 단위 내림 전의 차이를 쓰므로 `lag_seconds=300`이어도 지연일 수 있다. 주기·처리 시간과 마지막 성공 영수증, 경합·오류 기록을 확인한다. |
| `CLOCK_SKEW` | 기준 시각이 확인 시각보다 미래다. 지연이나 정상으로 간주하지 말고 DB 시계와 연결 대상을 확인한다. |
| `backlog` | `EMPTY`는 0건, `PENDING`은 1~1,024건, `OVER_LIMIT`은 1,024건 초과다. 초과 시 `pending`은 하한이다. 후속 발행에서도 계속 쌓이는지 확인한다. |

**발행과 수집은 별개다.** `collection=NOT_CHECKED`는 수집 상태를 검사하지 않았다는 뜻이다. 대기가 없어도 시간이 지나면 예약이 시작·종료되고 최근 관측과 수집 근거가 만료된다. 발행이 멎으면 대시보드는 이전 상태에 머문다. 수집 공백은 별도로 [범위별로 확인](#반입-후-범위별-수집-상태와-복구-확인)한다.

발행 간격과 실행 시간을 고려해 `next_command`에 표시된 읽기 전용 명령을 다시 실행한다. 값은 명령과 인자의 배열이다. 셸로 자동 실행하지 않는다. 예를 들어 직전 세대가 42였다면 다음과 같다.

```sh
python -m ops.observations status --diagnose --after-generation 42 --exports
```

`after_generation`과 비교한 `progress`는 `ADVANCED`(증가), `UNCHANGED`(동일), `REGRESSED`(감소), `MISSING`(현재 세대 없음)이다. 수동 발행도 세대를 올리며, 한 번의 동일한 값만으로 장애를 확정하지 않는다. 감소·누락 시 기존 비교 번호를 유지하므로 DB 전환·복원 이력을 확인한다. 번호는 선행 0 없는 1~9223372036854775807의 십진수로 한 번만 지정한다. 첫 조회에 번호가 없으면 비교 필드도 없다.

**경합으로 종료됐는지 확인하기.** 잠금이 없다고 해서 종료 이유를 추정하지 않는다. 주기 작업을 시작할 때 기존 `schedule` 명령에 `--diagnose`를 붙이면 잠금 경합 시에만 표준 오류의 한 줄 코드 대신 JSON을 받는다. 진단을 위해 두 번째 작업자를 띄우지 않는다.

- `code=PUBLISH_BUSY`와 `consecutive_busy` 1·2는 재시도 대기다. 성공하면 연속 횟수가 초기화된다. 3회째 `PUBLISH_BUSY_LIMIT`과 종료 코드 1이면 **그 프로세스**가 연속 경합으로 종료한 것이다. 표준 출력의 발행 영수증과 그 밖의 오류 코드는 기존과 같다.
- `last_success`는 이 프로세스에서 커밋한 마지막 `generation`과 `as_of`이며 첫 성공 전에는 `null`이다. stderr와 종료 코드를 보관한다. DB에 종료 사유를 쓰지 않으며 나중의 `status`만으로는 복원할 수 없다. `next_command`로 DB의 최신 세대를 대조하고, 경합 원인과 다른 작업자 유무를 확인한 뒤에만 기존 절차로 재시작한다.

**CSV 처리 확인.** `--exports`를 지정하면 같은 스냅샷에서 다음 `exports` 항목도 조회한다. 작업 ID, 요청자, 사유, 대역, CSV 본문은 읽거나 출력하지 않는다.

- `queued`는 아직 `QUEUED`로 보이는 건수다. 다른 작업자가 처리 중이지만 커밋하지 않은 건과 만료 후 정리 대기 중인 `expired_queued`도 포함한다. `oldest_wait_seconds`는 가장 오래된 요청부터의 초 수(내림)로 대기가 없거나 모든 요청이 미래면 `null`이다. 미래 대기 요청이나 미래 성공·실패 기록이 있으면 `clock_skew=true`다.
- `last_ready_at`, `last_failed_at`은 각각 마지막 `READY`, `FAILED` 감사 시각(UTC)이다. 기록이 없으면 `null`이다. 이미 만료된 CSV의 생성 성공도 남는다. 다운로드나 만료만으로 갱신되지 않으며 성공 기록이 현재 다운로드 권한을 뜻하지 않는다.
- DB 오류로 롤백된 시도는 `FAILED`가 아니다. 최장 대기가 늘어나면 쓰기 모드 서비스와 `export worker retry` 로그, DB 연결 및 감사 기록 가능 여부를 확인한다. 전환 훈련(`cutover`)에서는 쓰기 모드여도 CSV 작업자가 시작되지 않는다. 복구 뒤 대기 수와 감사 시각을 다시 비교한다. 진단은 재요청·재시작·파일 정리를 하지 않는다. 감사 시각 집계는 보관 이력을 스캔할 수 있으므로 상시 폴링하지 않는다.

`status`의 종료 0은 **조회 성공**이지 운영 정상 판정이 아니다. `--diagnose` 없이 `--exports`나 `--after-generation`을 쓰거나 세대 번호가 잘못되면 `INVALID_INPUT`으로 종료 1이다. 권한 부족·행 필터 적용·조회 제한 시간 초과 등 진단을 완료할 수 없으면 일부 값을 0으로 대신하지 않고 JSON 없이 종료 1이다. 잘못된 명령 구문은 종료 2다.

### 발행 세대와 원장 대조

웹에서는 [IP 할당 대시보드 → 발행 시점 대조](Allocation-Dashboard.md#발행-시점-대조)를 사용한다. 한 규칙이 부서 제한 없이 조회와 이력을 함께 허용한 범위만 검사하며 화면 세대를 반드시 지정한다. 아래 CLI는 웹 계정이 아닌 별도로 승인된 DB 역할로 실행한다.

HTTPS 계정 화면의 [대조 조건 복사](Allocation-Dashboard.md#대조-조건-전달과-재확인)는 `--vrf`, `--cidr`, `--expect-generation` 세 인자와 값만 제공한다. 운영자는 승인된 DB와 범위, 세대 번호를 확인해 아래처럼 인자별로 입력한다. 받은 문자열을 그대로 셸에서 실행하지 않는다. 현재 지도의 수집 점검용 `--as-of`와 다르다. 세대가 교체됐다면 번호를 빼지 말고 새 대조 결과의 조건을 다시 받는다.

`status`의 `pending`이 0이어도 뒤늦게 반입한 관측이나 장애 보고로 과거 판정이 바뀔 수 있다. DB 운영자는 조회를 승인받은 VRF와 그 관리망 안의 정규 IPv4 대역 한 곳(`/24`~`/32`)을 지정한다. 예를 들어 대시보드에 **세대 42**가 표시됐다면 다음과 같이 확인한다.

```sh
python -m ops.observations verify-rollup --vrf west-hq --cidr 10.10.32.0/24 --expect-generation 42
```

`--expect-generation`을 생략하면 조회 스냅샷의 최신 커밋 세대를 사용한다. 세대와 원장은 한 읽기 전용 트랜잭션에서 읽는다. 조회 도중 교체된 세대는 다음 조회에서 보인다. 명령은 이전 세대를 보관하거나 재발행하지 않고, 감사·outbox·원장을 변경하지 않는다.

검사는 발행 당시 DB 사본이 아니라 **지금까지 들어온 근거를 발행 기준 시각(`as_of`, UTC)에 적용**한다. 해당 대역의 발행 비트맵과 `ipam.inventory_at` 결과를 IP별로 비교한다. 총수가 그대로여도 서로 다른 그룹의 주소가 뒤바뀌면 차이를 찾는다. 기준 시각 이후에 관측된 이벤트, `/16` 요약, 웹 사용자별 필터, 그룹에 저장되지 않는 수집 완전성(`covered`) 자체는 검증하지 않는다. 예를 들어 256개 중 하나가 이미 `SEEN`이면 늦은 장애 보고로 256개 모두 수집 불완전이 되어도 활동 상태가 달라진 주소는 255개일 수 있다.

| `status` | 종료 | 확인할 내용 |
|---|---|---|
| `UNPUBLISHED` | 2 | 첫 발행 전이다. `generation`, `as_of`, `comparison`이 `null`이다. |
| `DIFFERENT` | 2 | 하나 이상의 차이가 있다. 지연 반입·소급 정정 및 발행 이력을 먼저 확인한다. 차이만으로 집계 손상을 단정하지 않는다. |
| `HISTORY_INCOMPLETE` | 2 | 차이는 없지만 발행 시각에 이력이 불완전한 주소가 있다. 당시 관리 대상 여부와 정책·부서 이력을 확인한다. |
| `EMPTY` | 2 | 선택 범위에 원장 주소도 발행 주소도 없다. VRF와 대역을 확인한다. |
| `MATCH` | 0 | 이력이 완전한 주소가 있고 차이와 제외된 주소가 없다. 수집 정상이나 할당 가능 판정은 아니다. |

`comparison`의 `ledger_count`는 발행 대상인 이력 완전 주소 수, `history_incomplete_count`는 원장에 있지만 이력이 불완전해 발행 대상에서 제외한 수다. `published_count`는 발행된 서로 다른 주소 수다. `matched_count`는 양쪽에 한 번씩 있고 아래 다섯 값이 모두 일치한 수다.

`difference_count`는 아래 네 건수의 합이다. 주소 하나를 다음 순서로 한 번만 센다.

1. `duplicate_count`: 두 개 이상 발행 그룹에 포함된 주소. 발행 대상이 아닌 경우에도 중복으로 먼저 센다.
2. `unexpected_count`: 발행 그룹 하나에 있지만 발행 대상 원장에 없는 주소.
3. `missing_count`: 발행 대상인데 발행 그룹에 없는 주소.
4. `changed_count`: 양쪽에 한 번씩 있으나 값이 다른 주소. `field_differences`는 관리·사용·담당 부서 코드(`managing_department_code`, `using_department_code`, `department_code`), 할당(`allocation`), 활동(`activity`)별 차이 건수다. 한 주소가 여러 항목에 해당하므로 이 값들은 합산하지 않는다.

`--expect-generation`은 선행 0 없는 1~9223372036854775807의 십진수다. 지정 세대가 없거나 달라졌으면 `GENERATION_MISMATCH`로 중단한다. 화면을 새로고침하고 세대를 다시 확인한다. 중복·잘못된 값은 `INVALID_INPUT`, 미래이거나 UTC 720시간 창을 만들 수 없는 발행 시각은 `INVALID_ROLLUP_TIME`이다. 권한 부족이나 대상 IP를 포함한 발행 그룹이 256개를 넘는 비정상 데이터는 `OPERATION_FAILED`다. 모두 JSON 없이 종료 1이다. 필수 인자 누락, `--as-of` 등 지원하지 않는 옵션은 JSON 없이 종료 2다.

#### IP별 차이와 이력 공백 확인하기

개별 IP 조회가 승인된 경우에만 `--details`를 붙인다. 같은 세대라도 두 명령 사이에 지연 반입이 있을 수 있으므로 **상세와 건수는 같은 응답에서** 확인한다.

```sh
python -m ops.observations verify-rollup --vrf west-hq --cidr 10.10.32.0/24 --expect-generation 42 --details
```

`comparison.details`에는 차이가 있거나 이력이 불완전한 IP만 숫자 오름차순으로 한 번씩 나온다. 요청 대역의 첫 주소와 마지막 주소를 포함해 최대 256개이며 중간에 자르지 않는다. `MATCH`와 `EMPTY`는 빈 목록, `UNPUBLISHED`는 기존처럼 `comparison: null`이다. 옵션을 생략하면 `details` 키가 없다. 상태와 종료 코드는 바뀌지 않는다.

| `reason` | 의미와 다음 확인 사항 |
|---|---|
| `DUPLICATE` | 발행 그룹이 둘 이상이다. `published_memberships`로 중복 규모를 확인하고 해당 세대의 그룹 구성을 점검한다. |
| `UNEXPECTED` | 발행 대상이 아닌데 한 그룹에 들어갔다. `ledger_status`로 원장 부재와 이력 부족을 구분한다. |
| `MISSING` | 이력은 완전하지만 발행 그룹에 없다. 해당 시각의 주소 등록·소급 정정 이력을 확인한다. |
| `CHANGED` | 발행 그룹 하나와 원장 값이 다르다. `changed_fields`에 표시된 부서·할당 이력 또는 관측 자료를 대조한다. |
| `HISTORY_INCOMPLETE` | 이력이 불완전하고 발행 그룹에 없다. 발행 대상에서 제외됐으므로 `difference_count`에는 넣지 않는다. |

`ip`는 해당 주소, `ledger_status`는 발행 기준 시각의 이력 완전(`COMPLETE`)·불완전(`INCOMPLETE`) 또는 원장에 주소가 없음(`ABSENT`)을 나타낸다. 수집 상태가 아니다. `published_memberships`는 해당 IP가 들어간 발행 그룹 수다. `changed_fields`는 `CHANGED`일 때만 관리·사용·담당 부서 코드, 할당, 활동 순으로 다른 **필드 이름**을 담고, 그 외에는 빈 목록이다. 실제 부서 코드나 값은 출력하지 않는다.

예를 들어 이력이 불완전한 IP가 두 그룹에 들어갔다면 `DUPLICATE` 한 줄에 `ledger_status: INCOMPLETE`와 `published_memberships: 2`가 함께 나온다. `history_incomplete_count`에도 포함되므로 이 건수를 `difference_count`에 더하면 중복될 수 있다. `reason`은 차이의 유형이지 발생 원인의 확정 판정은 아니다.

### 감사와 권한

등록·반입과 각 발행 회차가 성공하면 `ipam.observation_audit`에 DB 로그인 역할(`session_user`), 티켓, 시각, 작업과 해당 범위 또는 발행 세대가 저장된다. 파일은 처리한 바이트의 SHA-256과 건수를 남기며 감사 테이블에 파일 경로나 원문을 넣지 않는다. 결과의 `audit_id`로 확인한다. 응답 유실 시 재실행 전에 티켓과 해당 이력을 대조한다. 감사 저장 실패 시 해당 작업도 롤백한다.

이 명령은 웹 권한이 아니라 DB 접속 권한으로 실행한다. 설치 역할과 일상 작업 역할을 분리하고 개인별 DB 계정을 사용한다. 반입 역할에 암호 해시·세션 열람 권한을 주지 않는다. 프로필 검사는 `login_profile`의 `version`, `local_only`와 `login_user`의 `subject`, `must_change` 열만 읽는다.

**기존 운영 역할도 업그레이드 전에 확인한다.** 설치·등록·반입·발행 트랜잭션은 전용 프로필 행을 `FOR SHARE`로 다시 확인하고 커밋까지 잠근다. PostgreSQL 행 잠금을 위해 위 조회 권한 외에 `ipam.login_profile`의 `UPDATE (version)` 열 권한이 필요하다. 016에서 `version`은 1로 고정된다. `local_only` 변경 권한이나 테이블 전체 수정 권한은 주지 않는다.

`status`, `verify-rollup`, `batch-status`, `scope-status`, `address-coverage`, `block-coverage`, `inspect-source`, `inspect-events`, `inspect-coverage`, `inspect-replay`, `inspect-replacement`는 행 잠금용 수정 권한이 필요 없다. 수집 상태 조회와 **등록 후** 파일 검사 역할에는 프로필 조회 외에 등록 이력(`observation_audit.operation`, `scope_id`)과 `observation_scope` 조회가 필요하다.

- `publish`·`schedule`의 기본 발행에는 호출자 권한 함수 `ipam.refresh_rollup(timestamptz)`의 명시적 `EXECUTE`와 지도 조회 함수·원장·관측 이력 조회가 필요하다. `rollup_head` 잠금·조회·삭제·삽입, `rollup`·`rollup_region` 조회·삽입, `region_counts` 조회, `audit(id,changed_at)` 조회, `outbox(audit_id,published_at)` 조회·`published_at` 갱신, `observation_audit` 발행 기록 삽입·`id` 조회를 허용한다. [신규 설치용 역할 예시](Small-Site-Roles.sql)의 `ipatlas_publish`를 참고한다. `--bulk`는 별도로 `refresh_rollup_bulk` 실행 권한과 대량 발행용 조회 권한을 검토한다.
- `status --diagnose`는 기본 `status`처럼 프로필·017 설치 확인 외에 `rollup_head(generation,as_of)`, `outbox(audit_id,published_at)`만 조회한다. `--exports`를 추가하면 `export_job(status,requested_at,expires_at)`, `export_audit(action,at)` 조회 권한도 필요하다. 기존 프로필 확인 후 이들 진단 대상 테이블에 행 수준 보안이 적용되면 부분 집계 대신 조회를 거절한다. 정책을 우회하는 권한은 주지 않는다.
- `verify-rollup`은 프로필과 017 설치 확인 외에 `rollup_head(generation,as_of)`, `rollup(generation,vrf,block,members,managing_department_code,using_department_code,department_code,allocation,activity)` 조회 및 [지도 조회 함수와 그 원장·관측 이력 접근 권한](Account-Login.md#기존-원장-갱신)이 필요하다. 발행 권한이나 outbox·감사 행 조회 권한은 필요 없다. 지정 대역 전체를 대조할 권한이 있는 DB 역할만 사용한다. 기본 출력에는 개별 IP 목록이 없지만 작은 대역의 건수로 개별 상태 차이를 알 수 있다. `--details`는 추가 DB 권한 없이 IP를 표시하므로 결과 공유 범위도 확인한다. 두 방식 모두 부서명·코드 값과 비트맵은 출력하지 않는다.
- `batch-status`는 프로필 외에 `observation_audit(id,at,actor,ticket,operation,scope_id,sha256,accepted,duplicates,quarantined)` 조회가 필요하다. 명령은 `actor=session_user`로 제한한다. 역할 전환(`SET ROLE`)은 로그인 역할을 바꾸지 않는다. 이 조건은 직접 SQL에 대한 접근 제어가 아니다. 감사 열 조회가 승인된 담당자만 사용하며 공용 로그인 계정을 사용하지 않는다.
- **등록 전** `inspect-source`는 프로필 외에 `pool_leaf(vrf,cidr,state)`, `observation_scope(scope_id,vrf,network,mandatory)` 및 파일 종류에 따른 아래 대조용 조회 권한을 사용한다. 감사 테이블 설치 여부는 확인하지만 감사 행은 읽지 않는다. 해당 `/24` 전체를 확인할 권한이 있는 담당자가 실행한다. 진단 상한은 `address`의 `vrf`, `ip` 중 한 열이라도 조회할 수 없거나 현재 역할에 `address` 또는 `observation_scope`의 행 수준 보안이 적용되면 `NOT_CHECKED`다. 구간 표본의 상한 계산에 이벤트 조회 권한은 필요 없다. 표본 대조 자체에 필요한 권한이 없으면 기존대로 검사에 실패한다.
- `scope-status`는 `coverage_interval`의 `scope_id`, `start_at`, `end_at`, `completed_at`, `quality` 열 조회만 추가한다. `address-coverage`와 `block-coverage`는 여기에 `address`의 `vrf`, `ip` 열 조회를 추가한다. 세 명령 모두 기본적으로 관측 이벤트·격리 내역·티켓을 읽지 않는다.
- `inspect-replacement`는 `scope-status`와 `address(vrf,ip)` 조회 권한을 사용한다. 현재 역할에 `address`, `observation_scope`, `observation_audit`, `coverage_interval` 중 하나라도 행 수준 보안이 적용되면 일부 주소나 장애가 누락될 수 있어 `OPERATION_FAILED`로 중단한다. 원문 사유, 이벤트, 감사 티켓 조회 권한은 필요 없다.
- 수집 상태 조회 중 `block-coverage --activity`에만 `address(id)`, `observation_event(address_id,observed_at)`, `last_observation(address_id,seen_at)`, `observation_legacy(address_id,seen_at)` 조회를 추가한다. 이벤트 ID나 관측 원문은 필요 없다. 조회 권한이 없으면 일부 집계로 대신하지 않고 `OPERATION_FAILED`로 종료 1이다.
- 이벤트 검사는 `address(id,vrf,ip)`와 `observation_event(source,event_id,address_id,observed_at,scope_id,evidence_type)` 조회 권한을 추가한다. `--activity-at`에는 `last_observation`과 `observation_legacy`의 `address_id`, `seen_at` 열 조회도 필요하다. 이벤트 검사 중 `--activity-cidr`에만 `observation_scope(mandatory,freshness_seconds)`와 `coverage_interval(scope_id,start_at,end_at,completed_at,quality)` 조회 권한이 추가로 필요하다. 격리 테이블과 구간 사유는 읽지 않는다.
- 구간 검사(`--preview-at` 포함)는 `coverage_interval`의 `scope_id`, `start_at`, `end_at`, `completed_at`, `quality`, `reason` 조회 권한을 추가한다. `--impact-cidr`에는 `address(vrf,ip)` 조회도 필요하다. 구간 검사 중 `--activity`에만 `address(id)`, `observation_event(address_id,observed_at)`, `last_observation(address_id,seen_at)`, `observation_legacy(address_id,seen_at)` 조회를 추가한다. 이벤트 ID와 격리 내역은 읽지 않는다. 직접 SQL에 대한 접근 제어와 감사 기록 보존은 별도로 관리한다.

- `inspect-replay`는 `inspect-events --activity-at … --activity-cidr …`와 기본 `inspect-coverage`의 조회 권한이 모두 필요하다. `--faults`는 추가 권한을 요구하지 않는다. 격리 내역이나 감사 티켓은 읽지 않는다. 검사 대상 대역과 두 파일 전체의 조회 승인을 먼저 확인한다.

범위를 등록·검사·반입하거나 원천·주소·대역·발행 세대를 대조하려면 `ipam.vrf(vrf,management_cidr,deleted_at)` 조회 권한도 필요하다. 관리망을 확인할 수 없을 때 예시 대역으로 대신 처리하지 않는다. `status`와 `batch-status`에는 이 권한을 추가할 필요가 없다.

025·027을 설치한 시험 원장에서는 다음 권한도 필요하다. 개인별로 담당 범위 전체를 조회할 수 있는 역할을 사용한다. 교체 신청자와 승인자 모두 `ipam.vrf(vrf,management_cidr,deleted_at)` 조회가 필요하다. 일반 조회·반입 역할에 신청·승인 쓰기나 원장 수정 권한을 주지 않는다.

- 승인 시에는 신청자의 DB 로그인 이름·역할 ID와 로그인 가능 여부, DB `CONNECT`, 스키마 `USAGE`, 신청에 필요한 테이블·열 권한을 다시 확인한다. 별도 역할로 일시 전환해야만 신청할 수 있는 공용 로그인은 사용하지 않는다.
- 수집 판정·지도·이력·집계·IP 승인에는 `scope_replacement(old_scope,effective_at)` 조회 및 `scope_window`, `scope_assessment` 실행 권한이 필요하다. 이력이 가려지면 부분 결과로 대체하지 않는다. `inspect-source`의 상한 계산만 이력 조회 권한이 없거나 행 수준 보안이 적용되면 `NOT_CHECKED`를 반환한다.
- 신청·승인 역할에는 프로필 조회·행 잠금 권한, `observation_scope`, 등록 감사의 `scope_id,operation`, `pool_leaf(vrf,cidr,state)`, `address(vrf,ip)`, `scope_replacement(old_scope,new_scope,effective_at)` 조회가 필요하다. 신청자는 신청 테이블 `INSERT`와 발급 번호·시각 조회, 승인자는 신청 내역 조회와 교체 이력 `INSERT` 및 발급 번호·효력 시각 조회, 후속 범위 판정 권한을 사용한다. 기본 `READ COMMITTED`에서 실행한다. 고정 테이블 잠금 전용 트리거 외의 검사와 기록은 호출자 권한을 쓴다. 두 테이블의 수정·삭제·비우기는 허용하지 않는다.

## 범위와 인수 기준

### B03 · 신규 원천 등록 전 검사 계획

1. 부서에 배정된 단일 대역 안에서 운영자가 제안한 범위와 비식별 JSONL 표본을 대조한다. 필수 범위를 등록하거나 완료 구간을 만들지 않는다. 기존 ID는 거절하고 같은 VRF의 다른 필수 범위와 겹치면 별도로 표시한다.
2. 파일 한 개당 하나의 읽기 전용 DB 스냅샷을 사용한다. 이벤트와 구간 각각 등록 후 검사와 같은 행 판정·크기 제한을 적용하고 원문, 경로, 이벤트 ID, 다른 범위 ID는 결과에 넣지 않는다. 격리 예상·필수 범위 중첩·진단 상한 초과·원장 부재·미검사 시 검토를 요청한다.
3. 격리 DB에서 최소 권한, 동시 등록, 등록 전후 결과, 원장·감사 불변을 확인한다. HTTPS에서 등록 전에는 `NO_SCOPE`가 유지되고 실제 등록·반입을 거쳐서만 판정이 달라지는지 대조한다. 이 검사는 원천의 진위·방향·수집 주기·완전성에 대한 증명이나 운영 연결 승인이 아니다.

### B03 · 반입 결과 유실 시 대조 계획

1. 응답을 받지 못해도 같은 파일을 바로 재반입하지 않는다. 파일을 다시 열지 않고 DB 로그인 역할·티켓·범위·작업 종류·검토한 파일 해시가 모두 일치하는 반입 감사 기록만 읽는다. 원문·이벤트 ID·경로·로그인 역할명·티켓은 출력하지 않는다.
2. 일치 없음, 한 건, 여러 건과 격리를 구분한다. 여러 건을 합산하거나 마지막 한 건을 유실된 작업으로 단정하지 않는다. 조회에는 출력 상한을 두고 더 있는지 표시한다. 동시 반입 중에는 미커밋 기록을 보여 주지 않는다.
3. 전용 시험 DB에서 읽기 전용·최소 권한·다른 역할과의 분리·재실행을 검증한다. HTTPS 절차에서는 반입 결과 출력을 버린 후 대조만으로 처리 건수를 확인하고 관측 상태와 감사 기록이 변하지 않는지 검사한다.

### B03 · JSONL 파일 인수 검증 계획

1. 등록 전 표본 검사, 등록 후 검사, 실제 반입과 합성 반입이 동일한 파일 읽기 규칙을 사용한다. 최종 파일명의 심볼릭 링크와 일반 파일이 아닌 입력을 거절하고, 열기 직전에 FIFO로 교체돼도 작성자를 기다리지 않는다.
2. 경로 검사와 열기 사이의 파일 교체, 읽기 중 크기·변경 시각 등의 차이를 감지하면 파일 전체를 거절한다. 기존 크기·행 수 상한, 줄바꿈을 포함한 해시와 정상 파일의 행별 격리 규칙은 유지한다.
3. 격리 DB에서 거절 시 관측·구간·격리·감사 기록이 그대로인지 대조한다. HTTPS에서 거절된 완료 파일은 할당 보류를 해제하지 못하고, 검토한 일반 파일로 다시 반입한 뒤에만 상태가 바뀌는지 확인한다.

### B03 · 이벤트 파일 반입 효과 검증 계획

1. 720시간 양 끝과 경계 밖 1µs, 중복과 충돌, 다른 원천, 최신값에 가려진 과거 이벤트와 이전 기록을 구분한다. 같은 시각의 `ipam.evidence_at` 반입 전후 차이와 신규 `SEEN` 수를 대조한다.
2. 1행과 10,000행의 SQL 실행 횟수와 출력 크기를 확인한다. 기본 검사 권한, 추가 이력 조회 권한, 격리 예상 시 예측 생략, 동시 반입과 파일 교체를 각각 검증한다.
3. 격리 HTTPS에서 미관측과 수집 불완전 상태의 주소가 실제 반입 후에만 `SEEN`으로 바뀌고 지연 이벤트 재생으로 관측 주소가 중복 집계되지 않는지 확인한다.
4. `--activity-cidr`의 대역 전후 집계를 같은 시각의 `ipam.evidence_at` 및 HTTPS 응답과 대조한다. 다른 VRF의 동일 IP, 원장 공백, 파일과 대역의 차집합, 동시 복구·관측 및 256개 원장 IP·32개 필수 범위·10,000행의 조회 상한을 검증한다.

### B03 · 이벤트와 구간 연속 반입 검증 계획

1. 두 파일의 기본 검사 결과와 해시를 각각 대조한다. 한쪽이라도 격리가 예상되면 모든 단계의 예측을 생략하고, 경로 교체와 동시 반입이 있어도 처음 읽은 바이트와 한 스냅샷만 사용한다.
2. 반입 전과 해시를 대조한 각 반입 직후의 `ipam.evidence_at`, `block-coverage --activity`, 격리 HTTPS 조회를 같은 기준으로 비교한다. 중복·시각 경계·중첩 장애·부분 복구·새 장애를 구분한다.
3. 각 파일 10,000행, 원장 256개, 필수 범위 32개에서 SQL 호출 수와 이력 조회 대상을 대조한다. 기본 검사 권한, 이력 조회 권한 부족, 등록 이력 누락, 범위 한도 초과를 확인한다.
4. `--faults`를 붙여 선택 범위의 전후 진단을 같은 기준 시각의 `scope-status --faults --gaps --as-of`와 대조한다. 다른 필수 범위만 미복구인 경우, 같은 구간의 완료 시각이 다른 장애, 목록 한도와 동시 복구를 확인한다. 격리 HTTPS에서 지연 이벤트 반입 후 장애가 유지되고 부분 복구 후 예상한 공백만 남는지 검증한다.

### B03 · 구간 파일 반입 효과 검증 계획

1. 반입과 같은 검증·중복 규칙으로 파일을 한 번 읽고 같은 바이트의 해시와 예상 건수를 유지한다. 격리가 예상되면 일부 행만으로 복구를 예측하지 않는다.
2. 읽기 전용 스냅샷에서 장애·중복·시각 동률·부분 복구·동시 반입·파일 교체를 확인한다. 1행과 10,000행의 공백 진단 쿼리 수와 결과 상한을 대조한다. 장애 5,000건보다 나중에 완료된 복구 구간 5,000건이 겹칠 때와, 오래된 전체 보고 뒤에 장애와 부분 복구가 섞일 때 모두 판정 중 장애마다 파일 전체를 다시 읽지 않는지 PostgreSQL 실행계획으로 확인한다. 출력 대상 장애의 잔여 공백은 각 장애의 완료 시각을 기준으로 별도 계산한다.
3. 격리 HTTPS에서 확인한 기준 시각으로 예상 판정을 구하고, 해시를 대조해 실제 반입한 뒤 같은 시각의 범위 조회 결과와 대조한다. 지도와 승인 상태는 실제 반입을 기준으로 확인한다.
4. `--impact-cidr`의 양방향 변화 구간을 희소 원장의 `ipam.evidence_at` 반입 전후 결과 및 격리 HTTPS 지도의 IP별 표시 변화와 대조한다. 원장 256개·필수 범위 32개에서 주소별 SQL 반복이 없는지, 동시 복구와 조회 권한 누락 때 부분 결과가 나오지 않는지 확인한다.
5. `--faults`로 동일 구간의 완료 시각이 다른 장애, 동시각 정상 보고, 사유만 다른 중복을 구분한다. 장애와 공백 각각 32·33건 경계, 상한 밖의 장애가 다시 보이는 경우, 대역 영향과 조합했을 때의 권한·범위 수를 검증한다. 격리 HTTPS에서 구간을 부분·전체 복구하며 반입 전후 판정을 같은 시각의 실제 장애 목록과 대조한다.
6. `--activity`의 네 수를 같은 시각의 `ipam.evidence_at` 및 격리 HTTPS의 실제 반입 전후와 대조한다. 다른 VRF, 양 끝 시각, 최신값에 가려진 관측, 중복·부분 복구·동시 관측을 구분한다. 원장 256개·필수 범위 32개·10,000행에서도 관측 이력 조회는 추가 SQL 한 번으로 제한하며 기본 조회 권한은 유지한다.

### B03 · 재생 구간 진단 계획

1. `scope-status --gaps`는 한 범위, `address-coverage --gaps`는 한 주소의 모든 필수 범위에 대해 기준 시각의 보류 원인별 남은 구간을 표시한다. 조회마다 하나의 읽기 전용 DB 스냅샷과 기준 시각을 쓴다. 기본 출력과 판정·종료 코드는 그대로 유지한다.
2. 장애가 있으면 대표 장애와 최근 720시간의 교집합에서 더 늦게 완료된 같은 범위의 정상 구간만 뺀다. 장애가 없으면 완료 보고의 공백을 찾고, 허용된 끝 지연은 공백에서 제외한다. UTC 시각과 양 끝 포함 여부를 보존하고 시간순 최대 32개와 추가 여부만 반환한다.
3. 격리 DB에서 누락·만료·단일 시점 장애·동시 반입·최소 권한·출력 상한을 검증한다. 필수 범위가 32개여도 구간 계산은 추가 SQL 한 번으로 제한한다. HTTPS 절차에서 현재·과거 지도 조회 조건으로 미복구 구간을 대조하고 정상 복구 후에만 진단과 승인 결과가 모두 바뀌는지 확인한다.

### B03 · 한 수집 범위의 미복구 장애 목록 인수 기준

1. `scope-status --faults`는 지정한 한 범위에서 720시간 창에 남은 장애를 최신 완료 순으로 최대 32개까지 표시한다. 기존 대표 장애·판정·종료 코드는 바꾸지 않고 비공개 사유와 같은 내용의 중복을 제외한다.
2. `--gaps`와 함께 쓰면 장애마다 각자의 완료 시각 이후에 복구된 부분만 뺀다. 장애 목록과 각 장애의 잔여 구간에 각각 상한과 추가 여부를 둔다. 동일한 읽기 전용 스냅샷을 사용하고 장애 수만큼 SQL을 반복하지 않는다.
3. 격리 DB에서 동률·경계·과거 시점·다른 범위·최소 권한·동시 복구를 확인한다. HTTPS에서 두 장애 중 하나만 남았을 때도 보류되고 두 건 모두 복구된 뒤 수집 조건이 충족되는지 검증한다.
4. 대표 장애만 읽는 기본 조회에서는 중복 제거가 필요 없다. 격리 PostgreSQL에서 완료 시각·품질·시작 시각이 같은 4,096개 구간과 사유만 다른 중복 32건으로 검사한다. `work_mem=64kB`에서 대표 장애 판정 SQL의 임시 블록 읽기·쓰기가 모두 0인지, `--faults`에서는 중복을 제외한 앞 32개와 추가 여부가 유지되는지 확인한다. 이 검사는 전체 이력 탐색 비용이나 운영 지연을 보장하지 않는다.

### B03 · 과거 시점 수집 판정 대조 계획

1. `address-coverage`, `scope-status`, `block-coverage`, `inspect-replacement`에서 `--as-of`를 허용한다. 기존 현재 시각 조회의 결과 형식·종료 코드와 읽기 전용 권한을 유지한다. 시각은 시간대를 포함하고 최대 마이크로초까지 보존한다.
2. 같은 기준 시각으로 720시간 창과 `--gaps`를 계산한다. 격리 DB에서 주소의 여러 필수 범위, 장애와 지연 허용치 양 끝, 잘못된 시각·미래 거부를 `ipam.evidence_at`과 대조한다.
3. HTTPS 포털의 이력에서 과거 지도로 이동한 시각을 그대로 사용한다. 복구 전후에 동일한 시각의 주소·범위 판정과 남은 장애 구간이 현재 원장에 반영된 근거와 일치하는지 확인한다.

### B03 · 대역 수집 점검 인수 기준

1. 대역 안의 원장 주소, 각 주소의 필수 범위와 복구 구간을 하나의 읽기 전용 스냅샷에서 확인한다. 256개 주소와 32개 범위에서도 주소별로 SQL을 반복하지 않는다.
2. 희소 원장, 범위 중첩, 다른 VRF, 범위 미등록·한도 초과, 동시 반입, 최소 조회 권한을 격리 DB에서 확인한다. `NO_SCOPE`를 정상으로 처리하지 않는다.
3. 대역 전체를 읽을 수 있는 격리 HTTPS 계정으로 지도 기준 시각을 고정하고, 필수 범위 등록 전부터 일부 복구·단일 주소 장애·완전 복구까지 주소별 수집 판정을 CLI와 대조한다.
4. `--impact`의 단독 복구 수를 격리 DB에서 범위별로 정상 구간을 반입한 뒤 `ipam.evidence_at` 판정이 바뀐 주소 수와 대조한다. 여러 장애가 한 범위에 있어도 한 번만 세고, 같은 미충족 조합의 비연속 주소는 함께 집계하되 원래 `ranges`는 유지한다.
5. `--assume-recovered` 순서를 바꿔 단계별 신규 충족 수와 잔여 조합을 확인한다. 격리 HTTPS 지도 시각에 맞춰 `/24`와 `/32`의 정상 구간을 차례로 반입하고 각 단계의 예상과 실제 잔여 수·영향을 대조한다.
6. `--repair-budget`은 소규모 중첩 사례의 모든 조합과 대조한다. 단독 효과 상위 조합보다 공동 복구가 유리한 경우, 동률, 한도 내 효과가 없는 경우, 32개 범위에서의 SQL 횟수를 확인한다. 격리 DB에서 추천 조합을 복구한 뒤 `ipam.evidence_at`과 대조하고 HTTPS 지도 시각에 맞춰 남은 복구 대상이 바뀌는지 확인한다.
7. `--repair-target`은 각 목표를 달성하는 최소 조합을 전수 비교한다. 이미 달성한 목표, 초과 달성, 미등록·희소 원장으로 인한 달성 불가를 구분한다. 예산과 목표를 함께 요청해도 조합 계산은 한 번만 하고, 격리 HTTPS 지도 시각으로 복구 전후의 최소 범위 수를 대조한다.
8. `--activity`는 현재·과거 기준 시각의 `ipam.evidence_at`, 이벤트·구간 반입 미리보기 및 격리 HTTPS 지도 256개 주소와 대조한다. 중복 관측, 범위 미등록, 원장 공백, 동시 반입과 복구 가정을 구분한다. 기본 권한을 유지하고 필수 범위 32개에서도 이력 집계를 위한 추가 SQL은 한 번만 실행한다.

### D03 · 주소 지도 수집 점검 인수 계획

1. 계정 모드에서 필터와 권한을 적용한 주소만 센다. 최근 관측 기록이 있어도 수집이 불완전할 수 있다. 해당 주소를 두 색상 기준에서 모두 표시하고, 관측된 주소가 그중 몇 개인지 구분한다.
2. 같은 조회 결과 안에서 다음 대상에 포커스를 옮긴다. 키보드·좁은 화면·과거 조회·빈 결과·재조회에서 선택과 안내를 확인한다. 기존 미할당 관측 탐색과 변경 권한은 그대로 유지한다.
3. 격리 DB와 HTTPS에서 일부 구간만 복구한 경우와 한 주소에만 장애가 남은 경우를 대조한다. 복구 후 새로고침하면 수집 경고가 사라져도 관측 기록에 따른 보류는 남아야 한다.

### D03 · 수집 점검 조회 조건 전달 계획

1. 계정 전용 HTTPS 지도에서 조회된 수집 불완전 주소 한 개에만 전달 기능을 제공한다. 원장 응답의 VRF·IP·UTC 기준 시각만 `address-coverage`의 인자로 표시한다. 화면 URL, 사용자·부서 정보, 관측 출처와 인증 정보는 넣지 않는다.
2. 조건을 펼쳐 확인하고 명시적으로 복사한다. 복사 권한이 없으면 직접 선택할 수 있어야 한다. 키보드와 320px 화면, 선택 변경·권한 갱신·느린 복사 완료, 읽기 전용 사용자를 검증한다.
3. 격리 HTTPS에서 현재와 과거의 표시값을 검증한 후 전용 DB의 읽기 전용 명령에 넣어 판정과 기준 시각을 대조한다. 복구 후에는 전달 기능이 사라져도 관측에 의한 할당 보류는 유지한다.

### 전용 DB와 첫 할당

1. 계정 전용 DB에서 DB 운영자가 관측 작업 이력을 명시적으로 설치한다. 체험·SSO·전환 훈련 DB에서는 실행하지 않는다. 웹의 권한 관리자, 신청자, 승인자에게 수집 정책이나 관측 근거를 쓰는 권한을 주지 않는다.
2. 승인된 부서 배정 구간 안에 고정된 필수 관측 범위를 등록한다. 운영자가 검증한 JSONL 이벤트와 수집 구간만 분리해 반입한다. 근거를 자동 생성하거나 수집 시각을 연장하지 않는다. 반입 결과와 감사 기록은 함께 커밋한다.
3. 신청자는 수집 공백과 실제 관측을 구별한다. 30일 수집 요건을 충족한 미관측 주소만 신청 대상으로 검토하며 승인 직전에도 기존 서버 정책으로 다시 확인한다.
4. 집계는 반입이나 승인과 분리해 수동 또는 주기적으로 발행한다. 발행 전에는 대시보드가 0건을 꾸며내지 않아야 한다. 롤백 시 이전 세대와 미발행 기록을 보존한다. 주기 작업자의 중복 실행 차단과 종료·재시작, 수집 만료 반영을 확인한다.
5. 빈 격리 PostgreSQL부터 HTTPS·Chromium으로 대역 배정, 관측 반입, 신청·승인, 새 관측의 자동 재발행 뒤 주소 상태와 집계 대조까지 실행한다. 운영 장비 접속·실제 수집·서비스 배포는 범위 밖이다.

시험 의존성·Docker·OpenSSL·Chromium이 있는 환경에서 `IPATLAS_TEST_DOCKER=yes python -m unittest tests.test_observation_ops tests.test_rollup_schedule`과 `python -m tests.accounts_browser`를 실행한다. 두 경로 모두 전용 프로필의 **폐기용 DB와 합성 입력**으로 확인하며 `python -m ops.local check --browser`에도 포함된다.
