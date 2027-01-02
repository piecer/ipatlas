# IPAtlas · VRF별 IPv4 주소 관리

IPAtlas는 관리 부서·사용 부서·할당 이력과 관측 근거를 구분한다. v2는 PostgreSQL을 요청마다 조회하고, 승인된 변경과 감사·발행 대기를 한 트랜잭션으로 기록한다. 전용 DB의 계정 로그인과 로컬 합성 데이터 체험은 서로 다른 실행 모드다. 실제 사내 SSO나 운영 수집기에는 연결하지 않는다.

| 목적 | 시작 경로 | 데이터와 권한 |
|---|---|---|
| 대장·감시 도구 없이 10명 규모로 실습 | [소규모 합성 환경](docs/Small-Site.md#실제-자료-없이-바로-실습하기) | `python -m ops.local small-site` · 사용자 전환, 신청·승인, 종료 시 초기화 |
| 약 10명, `/24` 10개로 운영 시작 | [소규모 운영 절차](docs/Small-Site.md) | 전용 DB·HTTPS, 한 대역 조회부터 [승인 기록·기존 대장 대조](docs/Small-Site.md#인계와-기준-대장-대조)와 복원 확인. 자동 이관 없음 |
| 한 사람이 직접 IP 관리 | [1인 운영](#한-사람이-ip-관리하기) | `access` 한 번 로그인, 미리보기 후 직접 적용. 전용 DB 또는 임시 체험 선택 |
| 대역 등록부터 개별 IP 승인까지 한 탭에서 연습 | [기능 검증 모드](#한-탭에서-관리-기능-검증하기) | 임시 합성 DB, 역할 전환과 쓰기 허용 |
| 지도·대시보드·부서 계획 살펴보기 | [v2 실행 환경](#v2-바로-실행) 준비 후 `python -m ops.local demo --integrated` | 합성 데이터 읽기 전용 |
| 로그인·초기 설정·별도 승인자 운영 | [계정 로그인](#계정-로그인) → [초기 설정](docs/Initial-Setup.md) | 전용 DB와 HTTPS, 체험 사용자 전환 없음 |
| 권한 변경 검토 | [그룹과 팀별 권한](docs/Group-Access.md) | 권한 관리자 전용, 주소 승인자와 별도 |
| 관측 파일 확인·반입 | [운영자 CLI](docs/Observation-Intake.md) | DB 역할과 반입 승인 필요, 웹 로그인과 별도 |
| VRF별 Probe 등록 및 관리 | [Probe 관리와 지점 감시](docs/Probe-Monitoring.md) | 계정 포털에서 담당 VRF의 RevealNetwork 지점과 ARP·DHCP 임대 원천 연결을 관리한다. 등록망과 TCP 출발지 비교는 IP 사용 근거와 분리한다. |
| 검증 실행 | [자동 검사](#자동-검사) · [S2 읽기 시범](#s2--단일-vrf-읽기-시범) | 격리된 합성 시험, 운영 검증과 구분 |

## 한 사람이 IP 관리하기

**데이터를 계속 보관하려면** [전용 계정 서버](docs/Account-Login.md#1인-운영)를 `--enable-writes --single-operator`로 기동하고 `access`로 새로 로그인한다. 처음이면 **VRF·부서 설정**에서 관리할 네트워크와 부서를 등록하고 **IP 자원 관리로 이동**한다. 신청자·승인자 계정이나 권한 그룹을 만들 필요가 없다. 나중에 `--single-operator`만 빼고 재기동하면 같은 DB에서 기존 권한 분리 방식으로 돌아간다.

**우선 체험하려면** [v2 실행 환경](#v2-바로-실행)을 준비하고 `python -m ops.local demo --single-operator --port 18769`를 실행한다. 터미널에서 시험용 비밀번호를 설정하고 [로컬 화면](http://127.0.0.1:18769/)에 `access`로 로그인한다. 이 명령은 **종료하면 사라지는 합성 DB**를 사용한다. 실제 데이터와 운영 비밀번호는 넣지 않는다.

1. **IP 자원 관리**에서 VRF `dr`을 고르고 **관리 대역 추가**에 `10.10.52.0/24`와 이름을 입력한다.
2. **영향 미리보기 → 직접 적용** 후 같은 대역을 `DEV`에 **부서 배정**한다. 이때도 미리보기 후 직접 적용한다.
3. **IP 사용 등록**에서 `10.10.52.7`을 선택하고 용도를 입력해 직접 적용한다. 주소 상세와 **변경 이력 → 내 변경**에서 확인한다.

체험 예시는 관측 근거가 준비되어 있다. 전용 DB에서는 [관측 자료](docs/Observation-Intake.md)를 따로 준비한다. 관측 공백·최근 사용·보호 대상이나 중복 때문에 보류된 IP는 1인 운영으로도 할당할 수 없다.

감시 도구 없이 기존 사용 등록을 종료하려면 [강제 반납](portal/live.md#관측-자료-없이-강제-반납)을 이용한다. 담당자가 실제 미사용을 확인한 경우에만 가능하다. 신청을 적용하면 사용 등록이 끝나고, 최소 24시간 뒤 별도로 확정한다. 과거 이력은 보존한다.

## 한 탭에서 관리 기능 검증하기

[v2 실행 환경](#v2-바로-실행)을 준비한 뒤 저장소에서 `python -m ops.local demo --practice --port 18768`을 실행하고 [기능 검증 화면](http://127.0.0.1:18768/)을 연다. 기존 데모나 계정 서버를 바꿀 필요가 없다. **쓰기 가능한 임시 합성 DB**를 따로 만들며 종료하면 시험 데이터와 감사 이력이 삭제된다. 외부에 공개하거나 실제 데이터를 넣지 않는다.

**역할을 바꾸지 않고 검토하려면** 위 명령 대신 `python -m ops.local demo --practice --quick-apply --port 18768`을 실행한다. 대역 관리자(`manager`)로 기존 부서를 선택하면 대역 등록, 부서 배정, IP 사용 등록을 각각 **영향 미리보기 → 검증용 즉시 적용**으로 마칠 수 있다. 미리보기만으로는 저장되지 않는다. 같은 화면에서 **승인 요청**을 선택하면 아래의 별도 승인 절차를 그대로 시험할 수 있다.

1. **권한 관리자 (access) · 부서와 그룹 → 팀별 권한 → + 부서 등록**에서 `FIELD`와 `현장지원팀`을 등록한다. 기존 부서를 쓸 때는 바로 2단계로 간다. 그룹별 조회 범위도 시험하려면 **이 부서에 권한 추가**에서 그룹·VRF·CIDR을 지정하고 [사용자를 그룹에 배정](docs/Group-Access.md)한다.
2. **대역 관리자 · IP 자원 관리**에서 `lab`을 선택한다. **관리 대역 추가**에서 `10.10.48.0/24`와 대역 이름을 입력한다. **영향 미리보기 → 승인 요청 → 승인자로 전환해 검토 → 승인하고 적용 → 신청자로 돌아가기** 순서로 확인한다. 요청 ID를 복사하거나 다른 브라우저를 띄울 필요가 없다.
3. 같은 방식으로 해당 대역을 `FIELD`에 배정한다. **IP 사용 등록**에서 후보 IP를 선택해 용도를 입력하고 승인 후 사용 부서와 용도를 확인한다.

`--practice`는 4개 VRF의 통합 합성 데이터와 쓰기를 함께 켠다. 비워 둔 사유와 티켓은 검증용 값으로 기록한다. 역할 전환은 신청이나 승인이 아니다. 권한·중복·수집 공백 검사는 그대로 적용된다. 실제 계정 로그인, VRF 등록·확장·삭제, 다중 읽기 작업자는 이 모드에서 사용하지 않는다.

## 계정 로그인

운영 계정은 `python -m ops.accounts`로 별도 설치한다. [전용 DB 설치·HTTPS 기동·계정 복구](docs/Account-Login.md)를 참고한다. 기본 비밀번호·공개 회원 가입·체험 사용자 전환은 없다.

설치 전이나 업그레이드 중단 후에는 `python -m ops.preflight --profile accounts`로 [설치 상태와 다음 절차](docs/Account-Login.md#읽기-전용-사전-점검)를 확인한다. 전용 PostgreSQL 17에서만 사용하며 변경을 적용하지 않는다.

기본 권한 분리 모드의 빈 DB에서는 `access`로 로그인해 **접근 권한 관리 → 운영 초기 설정 → VRF 등록 → 부서 등록 → CIDR 직접 등록** 순으로 진행한다. 신청자·승인자 계정을 먼저 만들 필요가 없다. 공인·사설 IPv4 `/0`~`/32`를 VRF 관리망으로 정하고 그 안에 여러 상위 대역을 등록할 수 있다. 등록만으로 사용자 권한이나 개별 IP는 생기지 않는다. 일반 사용자의 대역 등록은 기존처럼 신청·승인을 거친다. 이 모드에서 [부서 배정과 IP 사용 등록](docs/Initial-Setup.md)은 별도 승인이 필요하다. 기존 DB는 [032까지 순서대로 갱신](docs/Account-Login.md#기존-원장-갱신)한다. 다른 대역을 추가할 때는 **관리망 확장**으로 먼저 범위를 넓힌다.

**사용자**에서 `access`를 검색하면 읽기 전용 **보호 계정**으로 표시된다. 잘못 등록한 빈 VRF는 계정 모드의 **운영 초기 설정 → 설정 VRF → VRF 삭제**에서 정리한다. 이력은 보존하며 같은 ID는 재사용할 수 없다.

부서 배정 후에는 [관측 근거 반입과 첫 IP 할당](docs/Observation-Intake.md)을 따른다. 등록 전 `python -m ops.observations inspect-source`로 비식별 JSONL 표본과 기존 범위 중첩을 읽기 전용으로 검사한다. [진단 상한 사전 점검](docs/Observation-Intake.md#진단-상한-사전-점검)에서 새 범위를 포함해 한 IP 또는 한 `/24`의 필수 범위가 32개를 넘는지 확인한다. 미검사는 통과가 아니다.

장애 복구 시 지연 이벤트와 구간 파일이 모두 준비됐다면 `inspect-replay`로 [두 파일을 순서대로 반입할 때의 변화](docs/Observation-Intake.md#이벤트와-구간을-순서대로-미리-보기)를 확인한다. 반입 전, 이벤트 반입 후, 구간 반입 후의 대역 집계를 한 번에 비교한다. `--faults`를 붙이면 선택한 수집 범위에 남을 장애와 시간 공백도 확인할 수 있다. 실제 반입은 별도다.

등록 후 `inspect-events --scope 범위ID --activity-at 기준시각 events.jsonl`로 [이벤트 반입 시 새로 관측됨으로 바뀔 IP 수](docs/Observation-Intake.md#이벤트-반입으로-새로-관측될-ip-수-확인하기)를 확인한다. 같은 IP의 여러 이벤트나 이미 관측된 주소를 신규 IP로 중복 집계하지 않는다.

대역 조회 승인을 받았다면 `--activity-cidr 대역`을 추가해 [대역별 관측 상태 변화](docs/Observation-Intake.md#대역별-관측-상태-변화-확인하기)를 비교한다. 새로 관측될 IP 중 수집이 불완전했던 주소와 수집이 정상이었던 주소를 구분한다. 이벤트를 반입해도 수집 공백은 그대로다.

등록한 범위에 구간 파일을 반입하기 전에는 `inspect-coverage --scope 범위ID --preview-at 기준시각 coverage.jsonl`로 [반입 전후의 수집 상태와 남을 공백](docs/Observation-Intake.md#구간-파일로-복구될지-미리-확인하기)을 비교한다. 격리 예상 행이 있으면 예측하지 않는다.

- `--faults` · [겹친 장애별로 반입 후에도 남을 공백](docs/Observation-Intake.md#반입-후에도-남을-장애별-공백-확인하기) 확인
- `--impact-cidr 대역` · 대역 조회 승인을 받은 경우 [수집 보류가 풀리거나 새로 생길 IP](docs/Observation-Intake.md#파일-반입으로-판정이-바뀌는-ip-확인하기) 확인
- `--impact-cidr 대역 --activity` · [수집 판정이 바뀌는 IP 중 관측 상태도 바뀌는 수](docs/Observation-Intake.md#수집-판정과-관측-상태-변화-구분하기) 확인. 이미 관측된 IP는 수집 장애가 생겨도 `SEEN`을 유지한다.

반입 후에는 `block-coverage --vrf VRF명 --cidr 대역 --activity --as-of 기준시각`으로 [미리보기와 실제 원장 집계](docs/Observation-Intake.md#반입-전후의-관측-상태를-원장과-대조하려면)를 비교한다. 대역과 관측 이력 조회 승인이 필요하며 원본 파일은 다시 읽지 않는다.

계정 포털의 주소 지도에서 **수집 불완전 → 다음 IP**로 점검할 주소를 찾는다. 관측 기록이 있어도 수집 공백이 남을 수 있다. 운영자는 `address-coverage --vrf VRF명 --ip IPv4주소`로 해당 주소의 필수 수집 범위를 확인한다. `scope-status --scope 범위ID --gaps`는 한 범위의 최근 30일 판정과 현재 보류 원인에서 복구되지 않은 시간 구간을 보여 준다. 같은 범위에서 장애가 겹치면 `--faults`를 추가해 [미복구 장애별로 남은 구간](docs/Observation-Intake.md#같은-범위에서-장애가-겹쳤다면)을 확인한다.

이미 등록된 필수 원천을 비교할 때는 `inspect-replacement --vrf VRF명 --old-scope 기존ID --new-scope 신규ID`로 [두 범위의 공통 주소와 미복구 구간](docs/Observation-Intake.md#필수-원천-교체-전-비교)을 확인한다. 읽기 전용이며 새 원천이 정상이어도 기존 원천의 공백은 해소되지 않는다.

격리된 합성 원장에서만 [교체 신청과 별도 승인](docs/Observation-Intake.md#필수-원천-교체-모의-승인)을 검증했다. 선택 설치 025·027은 기본 설치에 포함되지 않는다. 교체해도 직전 720시간 안의 기존 원천 공백은 남는다.

대역 조회 승인을 받은 운영자는 `block-coverage --vrf VRF명 --cidr 대역 --impact`로 [단독 복구 효과와 중첩 장애](docs/Observation-Intake.md#어떤-범위를-먼저-복구할지-정하려면)를 확인한다. 필요한 조회에 따라 다음 옵션을 붙인다.

- `--repair-budget 2` · [최대 두 범위로 가장 많은 IP의 수집 보류를 풀 수 있는 조합](docs/Observation-Intake.md#복구할-수-있는-범위-수가-제한된-경우)
- `--repair-target 255` · [원장 IP 255개 이상의 수집 요건을 충족하는 데 필요한 최소 복구 범위](docs/Observation-Intake.md#목표-ip-수에-필요한-최소-복구-범위)
- `--assume-recovered 범위ID` · 순서대로 반복해 [단계별로 보류가 풀릴 IP 구간](docs/Observation-Intake.md#복구-순서별-효과-미리-보기) 확인

반입 결과를 받지 못했다면 파일을 다시 넣기 전에 `batch-status`로 같은 DB 로그인 역할·티켓·범위·파일 종류·해시에 해당하는 감사 기록을 확인한다.

대시보드 집계는 한 번(`publish`) 또는 주기적으로(`schedule`) 발행하며 `status`로 최신 세대와 발행 대기를 확인한다. 집계는 관측 자료를 생성하지 않으며 미할당이 곧 사용 가능을 뜻하지 않는다.

대시보드 수치가 현재 원장과 다르면 **IP 할당 대시보드**에서 대역을 선택하고 [발행 시점 대조](docs/Allocation-Dashboard.md#발행-시점-대조)를 누른다. 한 규칙에서 부서 제한 없이 조회·이력을 모두 허용한 범위만 대조할 수 있다. 차이가 있는 IP와 이력이 불완전한 IP를 구분하고, 이력이 완전한 주소는 발행 시점으로 다시 조회할 수 있다.

HTTPS 계정 화면에서는 [대조 조건 복사](docs/Allocation-Dashboard.md#대조-조건-전달과-재확인)로 VRF·대역·세대 번호를 승인된 운영자에게 전달할 수 있다. 조치 후 **최신 집계로 같은 범위 재대조**를 누르면 직전 결과와 비교해 차이가 새로 생긴 IP, 지속된 IP, 일치로 바뀐 IP를 확인할 수 있다. 일치를 확인할 수 없는 주소는 **확인 필요**로 구분한다.

두 번 모두 차이가 난 IP는 [지속 차이 점검](docs/Allocation-Dashboard.md#지속-차이-점검)에서 이번 유형과 다른 항목별로 좁힐 수 있다. **우선 점검**은 발행 그룹 구성을 먼저 살펴보도록 해당 유형의 첫 주소로 이동한다.

이력이 완전한 지속 IP에서 [두 시점 원장 비교](docs/Allocation-Dashboard.md#두-시점-원장-비교)를 누르면 발행 시각의 원장과 현재 원장의 부서·할당·활동을 나란히 확인할 수 있다. [변경 타임라인](docs/Allocation-Dashboard.md#변경-타임라인)은 두 값이 같아도 중간에 변경됐다가 돌아온 내역을 보여 준다. 원장 변화가 없어도 발행 집계와의 차이는 남아 있을 수 있다.

타임라인의 [변경 유형별 필터](docs/Allocation-Dashboard.md#변경-유형별-필터)로 부서·할당·활동별 건수를 보고, 여러 항목이 동시에 바뀌었거나 활동이 **판정 불가**로 바뀐 시각만 골라 볼 수 있다. [기간 · 시각 이동](docs/Allocation-Dashboard.md#기간과-시각-이동)에서 KST 기간을 좁히고 원하는 변경으로 바로 이동할 수 있다.

[변경 추이](docs/Allocation-Dashboard.md#변경-추이)는 선택한 기간과 유형에서 변경이 가장 많았던 구간을 표시한다. 막대를 누르면 첫 변경으로 이동한다. [구간 확대](docs/Allocation-Dashboard.md#구간-확대) 후 유형별 가로 막대를 누르면 해당 변경만 볼 수 있고, 다시 누르면 원래 페이지로 돌아간다.

확대 구간의 [동시 변경 조합](docs/Allocation-Dashboard.md#동시-변경-조합)에서 어떤 항목이 자주 함께 바뀌었는지 확인하고, 발생 시각을 눌러 해당 원장 행으로 이동할 수 있다.

각 시각의 [전후 관측 근거 비교](docs/Allocation-Dashboard.md#전후-관측-근거-비교)를 누르면 활동 판정이 바뀌었는지, 새 관측이나 30일 경과, 수집 상태와 할당 변화가 있었는지 확인할 수 있다. [변경 시점 상세](docs/Allocation-Dashboard.md#변경-시점-상세)는 해당 IP의 원장을 주소 탐색에서 연다.

조회 승인을 받은 DB 운영자는 `verify-rollup --vrf west-hq --cidr 10.10.32.0/24`로 [발행 세대와 같은 시각의 원장을 대조](docs/Observation-Intake.md#발행-세대와-원장-대조)한다. `--expect-generation`에 화면의 세대 번호를 지정하면 다른 세대로 바뀌었을 때 검사를 중단한다. 자동으로 재발행하지 않는다.

개별 IP 조회도 승인받았다면 `--details`로 [어떤 IP가 누락·중복됐는지, 어떤 항목이 다른지](docs/Observation-Intake.md#ip별-차이와-이력-공백-확인하기) 확인한다. 기본 출력에는 IP 목록이 없다.

아래 의존성을 설치한 뒤 **합성 데이터로 로그인 절차만** 확인하려면 `python -m ops.local demo --accounts --integrated --enable-writes --port 18769`를 대화형 터미널에서 실행한다. 터미널에서 시험 전용 비밀번호를 설정한 다음 `http://127.0.0.1:18769/`에 `access`로 로그인한다. 이 DB는 종료 시 삭제된다. `--accounts` 없는 체험 사용자 모드는 운영용 인증이 아니다.

## v2 바로 실행

Linux/WSL, Python 3.11 이상, 로컬 Docker Engine, `psql`과 `createdb`가 필요하다. 저장소 루트에서 실행한다.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m ops.local demo --integrated --enable-writes
```

[v2 포털](http://127.0.0.1:18766/) · `--integrated`는 4개 VRF에 9,364개 합성 주소를 적재한다. 생략하면 기존 2개 VRF·512주소로 실행한다. `--enable-writes`를 빼면 조회와 미리보기만 가능하다. `--port`로 바꿀 수 있다. 실행할 때마다 네트워크를 끈 PostgreSQL 17 컨테이너를 새로 만들며 **Ctrl+C로 종료하면 그 DB도 삭제**한다. 화면의 체험 역할은 누구나 바꿀 수 있는 시험용 클레임이다. 외부 공개·실제 데이터 반입 금지.

**[IP 자원 관리](http://127.0.0.1:18766/?view=pools&vrf=core)** — **관리 대역 추가 → 부서 배정 → IP 사용 등록** 순으로 진행한다. 배정한 대역에서 IP를 고르고 용도를 적어 할당을 신청한다. 대역 신청은 같은 메뉴의 이력에서 검토한다. [첫 등록부터 사용 확인까지](docs/IP-Resources.md)

**[IP 신청·승인](http://127.0.0.1:18766/?view=requests&vrf=core)** — 개인별 **내 신청**, **승인 대기**, **내 승인 이력**에서 VRF·IP·작업·상태·신청일로 검색한다. 신규 승인 기한은 최대 24시간이며 예약 시작 등 더 이른 마감이 우선한다. 미할당은 실제 미사용을 보장하지 않는다. 반납 적용 후에도 최소 24시간이 지나고 별도 확정이 필요하다. [할당·반납 기준과 이력 조회](portal/live.md#변경과-승인)

**[IP 할당 대시보드](http://127.0.0.1:18766/?view=dashboard&vrf=core)** — 대역별 점유율을 비교하고 연속으로 필요한 IP 수를 입력한다. 총량만 충분한 대역과 연속 구간이 있는 대역을 구분하고 선택한 대역의 현재 주소, 향후 예약, 담당 부서별 수거 검토 내역까지 확인한다. [대시보드 이용법](docs/Allocation-Dashboard.md)

**[부서별 자원 계획 바로 열기](http://127.0.0.1:18766/?view=plan&vrf=core)** — 대역마다 지도를 넘기지 않고 현재 VRF 내 부서별 점유율, 30일 미관측, 수집 공백과 미할당 관측을 비교한다. 부서를 선택해 수요와 수거 가정을 입력하거나 **검토 IP 보기**로 개별 근거를 확인한다. 쓰기 허용 없이도 실행할 수 있다. [지표와 판단 기준](docs/Department-Planning.md)

1. `core`의 `.2`와 `lab`의 `.2`를 비교한다. `core`의 `.4`는 미할당 관측, `.112`는 수집 공백이다. 역할을 보안팀으로 바꾸면 보안팀 주소만 보인다.
2. 기존 원장 예시(부서 배정 대역 아님): 대역 관리자로 `core`에서 `.8`을 검색하고 변경 미리보기 → 할당 → `DEV`와 용도·사유·티켓 입력 → 영향 미리보기 → 승인 요청 순으로 진행한다. 새로고침 후에도 **IP 신청·승인 → 내 신청**에서 찾을 수 있다.
3. 승인자 역할로 전환하고 **IP 신청·승인 → core → 승인 대기**에서 `.8`을 선택한다. **요청 확인 · 승인**에서 ID 직접 조회도 가능하다. 승인 후 **내 승인 이력**에서 감사 번호를 확인하고 주소 탐색에서 `.8`의 사용 부서와 이력을 확인한다. 단건·지도는 바로 갱신되고 `/16` 통계는 다음 집계 세대에서 바뀐다.
4. 통합 모드에서는 `edge` → `10.10.11.0/24`를 선택한다. `.3`의 반납 이전 관측, `.4`의 예약 중 관측, `.5`의 미할당 관측, `.9`의 미래 예약과 `.112`의 수집 공백을 비교한다. `10.10.19.0/24`에서는 37개만 관리 대상이다.

### 자동 검사

계산 검사는 Node.js의 내장 테스트 실행기를 사용한다. CI는 아래 두 모듈을 별도 단계에서 실행한다. `ops.local check`만으로는 이 단계가 실행되지 않는다.

CI는 각자 격리된 PostgreSQL을 사용하는 다섯 작업을 병렬 실행한다. 모두 성공해야 `integration`이 통과한다. 한 작업만 재현하려면 `python -m ops.local check --shard core`처럼 실행한다.

- `core`: Node.js 계산(별도 단계), 계약, 기존 DB 검사와 아래 두 작업에 배정하지 않은 모든 Python 테스트. 새 모듈도 기본으로 포함한다.
- `observations`: `--shard observations`로 관측 운영 명령과 재처리를 검증한다.
- `publication`: `--shard publication`으로 스키마 업그레이드, 발행 주기, 집계 일정과 결과를 검증한다.
- `browser`: `python -m ops.local check --only-browser`로 포털과 계정 화면을 검증한다.
- `scenarios`: 통합·시범·S4·복구·S5를 순서대로 실행한다. 개별 명령은 [CI 설정](.github/workflows/test.yml)을 참고한다.

세 Python 작업은 동일한 `unittest` 탐색 결과를 모듈 단위로 나눠 클래스별 DB와 실행 순서를 유지한다. 로컬에서는 분할 없이 `check`로 기본 검사 전체를, `check --browser`로 기본 검사와 브라우저 검사를 함께 실행할 수 있다.

```bash
node --test tests/dashboard_metrics.mjs tests/planning_metrics.mjs
python -m pip install -r requirements-test.txt
python -m playwright install chromium --only-shell
python -m ops.local check --browser
python -m ops.local integrate --browser
```

`check`는 기본 프로필의 회귀·계약·경합 시험이다. `integrate`는 별도 폐기용 DB에 CSV·JSONL을 반입하고 장애 중 승인 차단, 복구·재승인, 역할별 전수 대조, 1·10·50명 단기 혼합 조회와 논리 복원을 검증한다. `--browser`를 추가하면 각각 실제 Chromium 화면도 확인한다. [구현 범위·제한](docs/Implementation.md) · [포털 안내](portal/live.md) · [OpenAPI v2](contracts/openapi-v2.yaml) · [CSV](importers/README.md) · [관측](connectors/README.md) · [집계](projections/README.md) · [부하 시험](benchmark/v2.md)

[여러 CSV 읽기 전용 대조](importers/README.md#합성-원장-읽기-전용-대조)는 합성 원장에서 지정한 시점·대역의 신규·변경 후보, 중복·격리, 입력에 없는 기존 주소를 구분한다. 운영 DB에 연결하거나 변경을 반영하지 않는다.

## 전환 후 점검 · 24시간과 7일

`python -m ops.local demo --integrated` 실행 후 [전환 후 점검](http://127.0.0.1:18766/?vrf=lab&view=followup)을 연다. `lab`의 `10.10.10.128/28`을 대상으로 전환 시점부터 24시간·7일 후까지의 부서별 할당과 관측 상태, 문의와 오판 사례를 비교하고 현재 주소 지도로 이동할 수 있다. **합성 이력을 재구성한 예시**로 실운영 인수 결과가 아니다. [시점과 미수집 표시 기준](docs/Post-Cutover.md)

## S5 준비 · 단일 대역 전환과 복귀 훈련

`python -m ops.s5 --browser`는 신규 격리 DB 한 곳에서 합성 `lab`의 `10.10.10.128/28`만 임시로 할당 승인하고 기존 원장으로 역반영한다. `--browser`를 생략하면 HTTP만 사용한다. [실행 순서와 판정](docs/S5-Rehearsal.md) · S4 현장 피크 장기 시험과 운영 인수 전에는 실제 쓰기로 전환하지 않는다.

## S4 · 고할당 원장과 복구 훈련

`requirements-test.txt` 설치 후 위의 `check`로 PostgreSQL 이미지를 준비한다. 아래 명령은 각각 별도 로컬 폐기용 DB를 사용한다. 운영 DB 주소를 입력받지 않는다.

```bash
python -m ops.s4 --rows 100000 --workers 2 --peak 25
python -m ops.failover
python -m ops.pitr
```

`python -m ops.local demo --integrated --read-workers 8`은 동일 포털의 병렬 읽기 전용 모드다. 쓰기와 S2 시범 인증은 병렬 모드에서 제공하지 않는다. [2천만 건 실행 조건, 결과와 출시 판정](docs/S4-Validation.md)

## S3 · 승인과 반납, 감사 및 CSV 내보내기

위 쓰기 허용 데모에서 `core`의 `10.10.10.3`을 반납하면 승인 직후에는 **반납 유예**로 표시된다. 24시간이 지나도 자동으로 미할당이 되지 않는다. 재검증 후 반납 확정을 별도로 승인하거나, 이전 상태를 복원하는 보상 변경을 승인한다. `10.10.10.7`은 보호 대상이라 반납할 수 없다.

**주소 탐색 → CSV 내보내기 → 현재 범위 CSV 받기**로 조회한 대역(`/16`~`/32`)과 적용한 필터에 맞는 주소를 내려받는다. 1인 운영에서는 빈 사유를 자동으로 채운다. 새로고침했거나 응답을 받지 못했다면 다시 신청하기 전에 **[내 CSV 작업](portal/live.md#내-csv-작업)**에서 접수 여부를 확인한다. 감사자는 적용 이력과 파일 반출 기록을 확인한다. 실제 외부 의존성 검사가 아닌 합성 보호 목록과 신청자 확인을 사용한다. [S3 절차와 제한](docs/S3-Changes.md)

## S2 · 단일 VRF 읽기 시범

`python -m ops.local pilot` 실행 후 [시범 포털](http://127.0.0.1:18767/)에서 **시험 SSO로 연결**한다. `core`의 `10.10.10.0/24`에 대해 조직도, 수집 공백, 기존 원장과의 차이를 확인할 수 있다. 사용자 선택과 변경 API는 열리지 않는다. 서버 시작 시 `--subject security`를 추가하면 보안팀 조회로 제한하며, `--outage`는 관측 원천의 장애 상태를 유지한다.

`python -m ops.local pilot --check --browser`로 조직 개편, 장애 후 재생과 실제 두 사용자 화면을 검증한다. [S2 설명 및 한계](docs/S2-Pilot.md). 운영 계정·SSO 공급자나 실제 네트워크 장비를 연결하지 않는 합성 시험이다.

## 그룹 권한 관리

`demo --integrated --enable-writes` 실행 후 상단 **체험 사용자 → 권한 관리자**로 전환한다. 일반 대역 관리자와 권한 관리자는 별개다. 그룹을 만들고 VRF·CIDR·담당 부서·기능을 지정한 뒤 사용자를 하나 이상의 그룹에 배정한다. 일반 사용자의 **내 권한**에서는 직접 소속과 상속 출처를 구분하고 기능별로 필터링할 수 있다. [정책과 검증 시나리오](docs/Group-Access.md)

**그룹**에서 직접 권한을 수정·회수하거나 연결된 그룹을 정리해 삭제할 수 있다. **사용자**에서는 비활성화와 삭제를 구분한다. 계정 또는 `--practice` 모드의 **팀별 권한**에서 부서 이름을 바꾸거나 사용하지 않는 부서를 삭제한다. [삭제 전 확인 사항](docs/Group-Access.md#수정과-삭제)

권한 관리자 화면의 **변경 이력**에서 작업과 대상 ID로 검색하고 기록을 펼치면 저장 당시의 전후 값·사유·요청 ID를 확인할 수 있다. [이력 조회 및 이전 기록 보기](docs/Group-Access.md#권한-변경-이력-확인하기)

권한과 감사 이력은 해당 시연 DB에만 남는다. 종료 후 다시 실행하면 초기 상태다. 합성 사용자 전환은 실제 로그인이나 SSO가 아니며 권한 관리자도 누구나 선택할 수 있다. 실제 데이터 또는 공용 서버에서 사용하지 않는다.

## v1 고정 샘플 실행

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

## v1 선택 검증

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
