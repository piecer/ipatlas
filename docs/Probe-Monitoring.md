# Probe 관리와 지점 감시 · RevealNetwork (CheckNetwork) 및 관측 원천 연결

## VRF 담당자의 Probe 관리

1. 권한 관리자는 **권한 관리 → 그룹 → 담당 그룹 → 권한 추가**에서 VRF, 그 VRF의 **관리망 전체**, **전체 부서**와 **Probe 관리**(`manage_probes`)를 선택한다. 필수 조회 권한도 부여되므로 해당 VRF 전체를 볼 수 있는 운영자 그룹에만 위임한다. 하위 그룹에도 상속된다. 일반 조회·신청·승인 및 권한 관리 전용 계정에는 자동으로 열리지 않는다. 분할된 규칙을 합치지 않으며 관리망 확장 시 전체 규칙을 다시 검토해야 한다. 명시적으로 `--single-operator`를 켜고 새로 로그인한 `access`만 예외다.
2. 운영자는 상단에서 담당 VRF를 선택하고 **주소 관리 → Probe 관리 → Probe 등록**을 연다. 저장 시 **활성화**를 체크해야 연결이 활성화된다. `--enable-writes`가 없으면 설정 조회만 가능하다. 지점 ID(소문자로 시작하는 영문 소문자·숫자·밑줄 32자 이내)는 VRF 안에서 고유하다. 같은 VRF에 여러 종류를 합해 32개까지 등록한다. ID·유형·소속 VRF 변경은 기존 연결을 삭제하고 새로 등록하는 작업이다. 같은 ID를 다른 VRF에서 사용해도 독립적으로 관리한다.
3. **RevealNetwork**는 아래 버전 2의 허용 게이트웨이 중 하나를 지정하고 지점명·로컬 IPv4 대역·인증 토큰을 입력한다. 관리망 안에서 대역을 선택하거나 표준 CIDR을 직접 입력한다. 접속점과 설치망은 서로 다를 수 있다. 지점별 실제 검사 목적지는 해당 VRF에 승인된 서비스 목록에서만 나온다. 저장은 포털 재기동 없이 반영되며 **다음 별도 수집부터** 연결을 시도한다. 변경 직후 이전 측정 결과를 새 설정의 결과로 사용하지 않는다.
4. **ARP / 임대(LEASE)**는 같은 VRF에 이미 등록된 [관측 원천](Observation-Intake.md)의 연결이다. 원천 ID와 유형·대역이 모두 맞아야 하며 임의 주소나 토큰을 받지 않는다. 표시 시각은 해당 원천의 마지막 이벤트 **수신** 시각이지 완전 수집이나 현재 정상의 증명이 아니다. 중지·삭제해도 기존 수집 작업, 사용 근거, 필수 관측 정책, 반납 판단은 변경하지 않는다. 승인된 원천 등록과 자료 반입은 기존 별도 절차로 진행한다.
5. 수정·중지·재개·삭제 시 사유를 남긴다. 같은 항목이 다른 화면에서 변경된 경우 저장하지 않고 다시 조회한다. 처리자·사유와 토큰 교체 여부 등 최근 20건은 선택한 VRF에서 확인한다. 응답이 끊겼으면 자동 재전송하지 말고 다시 조회한다. 비활성 항목도 등록 한도에 포함되며 VRF를 폐기하려면 먼저 연결을 삭제한다. API는 계정 전용 `GET /api/v2/probe-settings?vrf=...`, `POST /api/v2/probe-settings`이며 POST에 현재 세션의 CSRF 증명과 `X-Access-Revision`이 필요하다.

수집 범위는 한 번에 최대 256개씩 조회한다. 해당 유형이 첫 화면에 없으면 **다음 범위**를 눌러 찾는다. 다른 Probe에 이미 연결된 항목은 선택할 수 없다. 수정 중인 항목의 기존 연결은 다른 페이지에도 유지한다. API에서는 `next_scope`가 `null`이 아닐 때 그 값을 `scope_after`로 전달한다. 페이지와 관계없이 해당 VRF의 등록 목록과 변경 이력은 별도로 확인할 수 있다.

32개 등록 한도와 달리 게이트웨이별 `limit`은 **활성** 지점 수다. 수집 중 해당 VRF의 설정이 잠겨 있으면 저장하지 않고 `429 BUSY`로 알린다. 잠시 후 최신 목록부터 다시 확인한다. 권한 정책이 바뀌어 저장이 거절되면 다시 권한을 확인하고 이전 입력을 재전송하지 않는다.

### 최초 설치 및 허용 범위 (운영 인프라 담당자)

[공통 SQL 032와 계정 설치](Account-Login.md)를 적용하고 `requirements.txt`를 갱신한다. 기존 설치에서는 웹 읽기 역할에 `ipam.probe`, `ipam.probe_audit` SELECT, 쓰기 역할에 전자의 INSERT·UPDATE·DELETE와 후자의 INSERT만 추가한다. 수집기 DB 역할은 기존 읽기 권한에 `ipam.probe` SELECT만 추가한다. 웹에 수집기 개인 키, 수집기에 설정 쓰기 권한을 주지 않는다. ARP·임대 연결만 사용하면 수집기나 `--probe-dir` 없이도 관리할 수 있다.

RevealNetwork는 서버의 **승인 정책**과 담당자의 **지점 설정**을 분리한다. 포털과 수집기 양쪽에 같은 `--probe-dir`을 지정하고 그 안에 다음 버전 2 `config.json`을 한 번 준비한다. 예시의 공개 키 자리와 주소는 실제 승인값으로 교체한다. 게이트웨이 CIDR은 `/24`~`/32`이며 개별 `/32`를 권장한다. 동일 포트에 겹치는 허용 범위는 VRF가 달라도 거부한다. 허용 규칙의 `limit` 합계는 전체 8개 이하, 서비스도 전체 8개 이하이며 두 목록의 VRF 집합은 같아야 한다. 사용자 입력으로 이 한도를 바꾸거나 대상 서비스를 추가할 수 없다.

```json
{
  "version": 2,
  "generation": "managed-01",
  "public_key": "REPLACE_WITH_COLLECTOR_PUBLIC_KEY_HEX",
  "gateways": [
    {"vrf":"core", "cidr":"192.0.2.10/32", "port":8443, "limit":1},
    {"vrf":"branch", "cidr":"192.0.2.12/32", "port":8443, "limit":1}
  ],
  "services": [
    {"vrf":"core", "ip":"10.10.10.2", "port":443},
    {"vrf":"branch", "ip":"10.20.10.2", "port":443}
  ]
}
```

인증은 수집기 전용 키 쌍을 사용한다. 아래는 **신규** 환경에서만, 비밀 관리 작업 공간에서 실행한다. 개인 키를 화면·명령행 인수·웹 환경에 남기지 않는다. 생성한 `collector-key.env`는 수집기 서비스의 별도 비밀 환경 파일로만 공급하고, 표준 출력의 **공개 키**만 `public_key`에 넣는다. 운영 키 파일은 소유자만 읽도록 한다.

```sh
umask 077
python -c 'from nacl.public import PrivateKey; k=PrivateKey.generate(); f=open("collector-key.env","x"); f.write("IPATLAS_COLLECTOR_PRIVATE_KEY="+bytes(k).hex()+"\n"); f.close(); print(bytes(k.public_key).hex())'
```

운영 HTTPS에는 `Bearer ` 접두어 없이 영숫자 또는 `._~+/-` 16~512자와 선택적 `=` 패딩(최대 2개)으로 된 토큰을 입력한다. 웹에서 공개 키로 봉인하고 수집기만 개인 키로 연다. DB에는 암호문, 이력에는 교체 여부만 남기며 토큰·암호문은 응답에 포함하지 않는다. 이름과 사유에는 비밀을 입력하지 않는다. 요청 본문을 기록하는 프록시·디버그 로그는 금지한다. 동일 접속점에서 토큰 생략은 유지, 변경 시 새 토큰은 필수다. 키 교체 시 수집을 중지하고 새 공개 키와 개인 키를 함께 배포한 뒤 모든 연동의 토큰을 다시 입력한다. 격리된 `--local-accounts`는 `public_key: null`과 루프백 HTTP만 허용하고 토큰을 받지 않는다.

웹은 **기동 시** 허용 정책을 읽는다. 버전 1에서 전환하거나 정책 자체를 변경할 때는 수집을 중지하고 `generation`을 교체한 뒤 포털을 재기동한다. 기존 파일의 지점·인증 변수를 DB로 자동 이관하지 않는다. 담당자가 UI에서 등록한 뒤 `--check`로 확인하고 수집을 재개한다. **이후 지점별 변경에는 파일 수정이나 재시작이 필요 없다.** 버전 2의 결과는 VRF별 `latest-<vrf>.json`으로 분리하며 한 VRF에서 대조 중 변경이 발생하면 해당 발행을 건너뛸 수 있다. 승인된 게이트웨이가 없는 경우 RevealNetwork는 사용할 수 없다. 버전 1은 기존 파일 기반 감시를 유지하며 UI의 RevealNetwork 등록과 혼용하지 않는다.

## 지점 감시

**현황 및 분석 → 지점 감시**에서 현재 VRF의 서비스와 지점별 TCP 결과를 확인한다. 선택한 IP로 좁히거나 주소 탐색에서 현재 할당 주소의 감시 화면으로 이동할 수 있다. 목록은 전체 IP 사용률이 아니다. 운영자가 명시한 서비스 중 현재 관리망 안에서 `ASSIGNED`이고 이력이 완전하며 로그인 계정이 읽을 수 있는 것만 포함한다. 등록된 서비스가 없거나 접근할 수 없으면 비어 있다.

‘30초 자동 조회’를 켜면 현재 화면이 보이는 동안 중앙의 저장 결과만 주기적으로 읽는다. 탭이 숨겨지면 멈추며, VRF나 IP를 바꾸거나 다른 화면으로 이동하면 선택이 해제된다. 자동 조회는 로그인 유휴 시간을 연장하지 않는다. 수집 주기와 화면 조회 주기는 별개다.

## 설치 위치 검토

1. 지점별로 운영자가 확인한 **VRF와 로컬망**을 Probe 관리(버전 2) 또는 아래 `sites`(버전 1)에 등록한다. `origin`은 중앙이 접속할 API 게이트웨이이고, `local_cidr`는 Probe가 대상에 연결할 때 사용할 것으로 기대하는 IPv4 대역이다. 서로 같을 필요는 없다. `services`는 점검을 승인한 개별 목적지다. 설치망을 등록해도 대역을 탐색하거나 대상을 추가하지 않는다.
2. `--check`로 현재 VRF 관리망과 할당을 대조한다. 승인된 수집 후 **지점 감시 → RevealNetwork 설치 위치 검토**에서 지점 ID·등록 VRF·등록 로컬망을 확인한다. 대역을 누르면 같은 VRF의 주소 탐색 또는 통계로 이동한다. 필터와 계정 권한을 적용한 서비스만 카드에 집계한다. 서비스가 하나도 표시되지 않는 지점은 운영자 `--review`에서 확인한다.
3. 출발지 불일치가 한 건이라도 있으면 해당 서비스의 TCP 결과와 함께 표시한다. 인터페이스, 정책 라우팅, 컨테이너 네트워크 및 등록값을 현장에서 확인한다. 다른 VRF와 주소가 겹칠 수 있고 경로별로 출발지가 다를 수 있다. **일치는 실제 VRF, 서브넷 마스크나 물리적 설치 위치의 증명이 아니다.**

연동 기준은 `revealnetworktroble`의 `checknetwork-api` (`2f8c928`)다. `GET /readyz`와 `POST /api/v1/reports`를 그대로 쓴다. 별도 계정 콘솔 `checknetwork-service`의 `/api/v1/health`는 `/readyz` 대신 쓸 수 없다. `ipatlas-events`는 승인된 ARP·임대 자료를 변환하는 오프라인 명령으로 이 감시와 별개다.

성공한 TCP 결과의 `details.remote_address`가 요청과 같은지 확인한 뒤 `details.local_address`에서 IPv4를 읽어 등록망과 비교한다. 저장하는 것은 서비스별 `source_check` 판정뿐이다. 원본 출발지 IP·임시 포트는 저장하거나 사용자에게 전송하지 않는다. 출발지 필드가 없거나 연결 실패·수집 중단·만료·할당 변경이면 미확인이다. 등록망이 있는데 성공 응답의 소켓 형식이 잘못됐으면 그 보고서 전체를 거부한다. 출발지와 등록망의 불일치 자체는 TCP 실패가 아니다.

`GET /api/v2/probes`는 현재 서비스 조회 권한 외에 **같은 VRF에서 부서 제한 없이 설치망 전체를 포함하는 한 개의 read 규칙**이 있을 때만 `sites[].local_cidr`와 해당 `observations[].source_check`를 제공한다. 부분 권한을 합치지 않는다. 등록망이 없거나 범위 밖이거나 설정·스냅샷이 손상되어도 두 필드를 생략한다. 아직 수집하지 않았거나 만료됐으면 권한이 있는 등록망은 보이되 판정은 미확인이다.

## 운영 구조

- 지점마다 기존 CheckNetwork API 한 개를 배치한다. 지점은 하나의 VRF로 라우팅을 제한한다. `ready`는 API 준비, `limited`는 경로 추적 미지원이지만 TCP 점검 가능, `not_ready`는 시작·종료 중이다. 준비 확인과 TCP 결과 전송을 별도로 처리하므로 준비 상태가 양호해도 보고서가 거부될 수 있다.
- 중앙의 Linux 단발 수집기 `ops.probes`가 목록과 PostgreSQL 원장을 읽고, 지점별 `/readyz` 확인 후 같은 VRF의 허용 서비스만 `/api/v1/reports`로 확인한다. `127.0.0.1`을 운영 대상 IP로 등록하면 중앙이 아닌 지점 자신을 가리키므로 운영 프로필에서는 거부한다. 목적지 CIDR·호스트명·URL 경로·동적 포트 목록·리다이렉트는 지원하지 않는다.
- 수집기는 로컬 전용 디렉터리의 결과 파일을 원자적으로 교체한다. 지점 감시는 이 파일과 원장만 읽는다. **조회·새로고침으로 진단을 실행하지 않는다.** 게이트웨이 주소는 담당자 설정에만 제공하고, 인증 정보, 원격 오류문, 원본 보고서는 브라우저로 보내지 않는다. 기본값은 감시 비활성이다. 시범·연습·일반 합성 데이터 모드는 지원하지 않는다.
- `ok`는 TCP 연결 성립, `failed`는 연결 실패 또는 검사 제한시간 초과다. 제한시간은 연결 시도 전에도 끝날 수 있다. `unknown`은 측정값이 없거나 신뢰할 수 없다는 뜻이다. 지점 연결 불가·인증 거부·응답 오류·실행 용량 부족·수집 만료를 대상 장애로 세지 않는다. 지연값 0 ms와 미측정을 구별한다.
- 지점별로 원장 ID·주소 버전·정책 버전·유효 시작·부서와 주소를 고정한다. 로그인 계정의 현재 네트워크·부서 읽기 권한을 다시 검사하고 재할당 전 관측은 지연값과 함께 제외한다. 기존 `SEEN / QUIET / UNKNOWN`이나 반납 판단에는 주입하지 않는다. 별도 패킷 수집원에서도 점검 트래픽을 사용 증거로 세지 않도록 필터링한다.

## 기존 파일 설정(버전 1)과 공통 기동 조건

먼저 [전용 계정 DB와 HTTPS 포털](Account-Login.md)을 준비한다. 설치한 포털과 수집기가 같은 DB를 가리켜야 한다. 수집기는 해당 DB의 계정 프로필, VRF, 원장과 관련 이력을 읽을 수 있는 전용 OS/DB 계정으로 실행한다. 수집기 자체는 DB 읽기 전용 트랜잭션만 사용한다. 웹 역할·DB 권한·로그인 정책을 추가로 부여하지 않는다.

운영자가 허용한 IP:포트와 Probe만 등록한다. 지점 앞의 HTTPS 게이트웨이는 **중앙 발신지 제한, 인증 및 대상별 송신 ACL**을 적용하고 `GET /readyz`, `POST /api/v1/reports`만 통과시킨다. 프라이빗 주소용 CheckNetwork는 격리망의 루프백에 두고 인증 게이트웨이가 Bearer를 검증한다. `trusted-local` 자체를 공인망에 열지 않는다. CheckNetwork `public` 모드는 사설 주소를 차단하며 이 제한을 해제하지 않는다. 인증서는 지정한 지점 IPv4의 IP SAN을 포함해야 한다. 기본 CA 또는 수집기 전용 `SSL_CERT_FILE`로 검증한다.

예시 경로는 `/var/lib/ipatlas/probes/config.json`이다. 아래 예시 주소는 문서용이며 실제 운영자의 승인 목록으로 바꾼다. 디렉터리는 신뢰하는 동일 OS 계정에서만 읽고 쓰도록 0700, 파일은 0600으로 둔다. 웹 서비스에서는 가능하면 읽기 전용 마운트로 제공한다. 별도 설치·복구·설정 교체 시마다 `generation`을 새 값으로 바꾸고 포털을 재기동한다. DB 복제본 간에 파일을 공유하거나 예전 설정과 파일을 함께 복원하지 않는다.

```json
{
  "version": 1,
  "generation": "initial-01",
  "sites": [
    {"id": "seoul", "name": "서울 본사", "vrf": "core", "local_cidr": "10.10.20.0/24", "origin": "https://192.0.2.10:8443"},
    {"id": "busan", "name": "부산 지사", "vrf": "core", "local_cidr": "10.10.30.0/24", "origin": "https://192.0.2.11:8443"}
  ],
  "services": [{"vrf": "core", "ip": "10.10.10.2", "port": 443}]
}
```

지점·서비스는 각각 1~8개, 지점 ID는 소문자 영문으로 시작하는 영문 소문자·숫자·밑줄 32자 이내다. 지점명은 표시 가능한 1~40자, `generation`은 영숫자·`_`·`-` 1~64자다. ID·지점 주소·서비스 키는 중복할 수 없으며 VRF별로 양쪽 목록이 모두 필요하다. 각 서비스는 같은 VRF의 모든 등록 지점과 조합된다. `config.json`은 16 KiB, `latest.json`은 64 KiB 이하이다.

`local_cidr`는 지점당 하나이며 네트워크 경계에 맞는 표준 IPv4 CIDR로 쓴다. 운영에서는 0/8, 루프백, 링크 로컬, 멀티캐스트, 예약 대역과 겹치면 거부한다. `--local-accounts`는 루프백 안에서만 가능하다. 현재 VRF의 관리망 밖이면 그 지점의 준비 확인과 TCP 요청을 모두 생략한다. 기존 설정에서 이 필드를 생략하면 종전 TCP 감시는 유지하고 위치 판정은 하지 않는다. `null` 또는 빈 문자열은 생략이 아니다. 수집기와 포털을 함께 갱신한 뒤 설정을 교체하고 새로 수집한다.

버전 1은 수집기에만 `IPATLAS_PROBE_<대문자 지점 ID>` 환경 변수를 비밀 관리 도구로 전달한다. 예시에서는 `IPATLAS_PROBE_SEOUL`과 `IPATLAS_PROBE_BUSAN`이다. 16~512자의 Bearer 토큰을 사용하고 설정·CLI 인자·웹 환경·저장소에 값을 남기지 않는다. 자격 증명 하나라도 없으면 실행을 시작하지 않는다. DB 접속 설정은 기존 IPAtlas PostgreSQL 실행 환경을 사용한다. 버전 2는 이 환경 변수로 대체하지 않는다.

### 가동 전 확인

수집기용 비밀과 DB 설정이 주입된 **전용 실행 환경**에서 다음 명령을 한 줄씩 실행한다. `--check`는 목록, 지점별 인증 정보 형식, 계정 DB 프로필과 현재 할당을 읽는다. `--status`는 지점 인증 정보 없이도 기존 결과와 현재 할당을 대조한다. 두 옵션 모두 DB 조회는 하지만 **지점 HTTP 요청이나 파일 발행은 하지 않는다**. 로그인 사용자의 화면과 달리 버전 1은 모든 구성 VRF를 합산하고 버전 2는 정책에 지정된 VRF별로 활성·허용 건수와 점검 결과를 구분한다. 버전 2에서 활성 지점이 없거나 허용되지 않는 활성 지점이 있으면 코드 3으로 보고한다. 한도를 낮춰 초과된 규칙은 임의로 지점을 선택하지 않고 해당 규칙의 수집을 중지한다. 불필요한 지점을 중지하거나 삭제한 뒤 다시 점검한다. `--check` 성공만으로 지점 인증이나 실제 연결, 파일 쓰기 권한까지 확인한 것은 아니다.

```sh
python -m ops.probes --probe-dir /var/lib/ipatlas/probes --check
# 첫 점검이 통과하고 실제 지점 점검이 승인된 경우에만 한 번 수집한다.
python -m ops.probes --probe-dir /var/lib/ipatlas/probes
python -m ops.probes --probe-dir /var/lib/ipatlas/probes --status
python -m ops.probes --probe-dir /var/lib/ipatlas/probes --review
```

| 종료 코드 | `--check` | `--status` |
|---|---|---|
| 0 | 모든 설정 쌍이 현재 할당과 일치 | 모든 설정 쌍에 유효한 TCP 성공 결과가 있음 |
| 1 | 설정·인증 정보 형식·DB 등 실행 오류 | 설정·DB 등 실행 오류 |
| 2 | 잘못된 명령행 | 잘못된 명령행 |
| 3 | 미할당·범위 밖 등으로 일부 또는 전체 제외 | 미수집·손상·만료·미확인 또는 현재 할당에서 제외된 쌍 존재 |
| 4 | 해당 없음 | 모든 쌍에 유효한 결과가 있지만 TCP 실패가 있음 |

`configured`는 같은 VRF의 지점과 서비스 조합 수, `eligible`은 설치망과 현재 할당 조건을 통과한 조합 수다. `ok + failed + unknown = eligible`이다. 실패와 미확인이 함께 있으면 종료 코드 3을 우선하고 `failed`도 확인한다. `limited`는 경로 추적에만 해당하므로 TCP 결과가 모두 성공이면 코드 0이 가능하다. 수집 명령 자체의 코드 0은 서비스 성공이 아니다. 버전 2에서는 활성 지점이 없거나 설정이 동시에 바뀌면 발행 없이 종료할 수 있다. `Published`의 실제 지점 수와 `--status`를 확인한다.

버전 2 정책에서 VRF를 통째로 제거해도 DB에서 활성화된 RevealNetwork 지점은 남는다. 이 경우 `--check`, `--status`, `--review`는 해당 VRF의 활성 수와 `authorized=0`을 표시하고 검토 필요(3)로 처리한다. 그 VRF의 파일이나 인증 정보는 확인하지 않고 연결도 하지 않는다. 정책을 복구하거나 관리 화면에서 해당 지점을 중지·삭제한다. 비활성 지점과 ARP·임대 연결은 이 검사에 포함하지 않는다.

설치망을 등록하면 `outside`는 관리망 밖인 지점 수다. `--status`는 등록망이 있는 유효 조합의 `source_match`, `source_mismatch`, `source_unknown` 수도 제공하되 기존 TCP 종료 코드는 유지한다. **`--status`가 0이어도 출발지는 불일치할 수 있다.**

`--review`는 지점 인증 정보 없이 현재 원장과 저장 파일만 읽는다. 지점 ID, VRF와 등록망을 출력하므로 운영자 전용 터미널에서 실행한다. 모든 지점이 `match`이면 0, 그 외 검토 필요는 3이다. 실행 오류는 1, 구문 오류는 2다. 아래 순서로 판정하며, 집계 대상은 현재 유효한 조합이다.

| 판정 | 의미 |
|---|---|
| `unregistered` / `outside` | 로컬망 미등록 / 현재 VRF 관리망 밖 또는 VRF 비활성 |
| `mismatch` | 등록망 밖의 출발지가 하나 이상 있음 |
| `unknown` | 대조할 수 있는 출발지가 없음. 현재 유효한 대상이 없는 경우 포함 |
| `partial` | 일부 일치하고 나머지는 미확인 |
| `match` | 대조 대상이 한 건 이상이고 모두 일치 |

웹 서버는 지점 인증 정보가 없는 별도 환경에서 시작한다.

```sh
python -m ops.accounts serve --origin https://atlas.example.internal:8443 \
  --cert /etc/ipatlas/server.crt --key /etc/ipatlas/server.key \
  --probe-dir /var/lib/ipatlas/probes
```

웹 서버의 기존 인자를 유지하고 `--probe-dir`만 추가해도 된다. `--enable-writes`는 감시에 필요하지 않다. 기존 1인 운영 계정은 새로 로그인한 뒤 임시 원장 범위로 조회한다. 일반 권한 관리 전용 계정에는 주소 읽기 권한이 없다. `GET /api/v2/session`의 `probes: true`는 화면 사용 가능 여부다. `GET /api/v2/probes?vrf=core` 또는 `&ip=10.10.10.2`는 인증된 현재 범위만 반환한다.

## 주기 운영과 장애 대응

중앙 한 곳에서만 [단발 서비스](../ops/systemd/ipatlas-probes.service)와 [90초 타이머](../ops/systemd/ipatlas-probes.timer)를 사용한다. 브라우저가 닫혀도 수집되며 30초 화면 조회가 이를 대신하지 않는다. `OnBootSec=15s`는 부팅 기준이므로 이미 가동 중인 호스트에서는 타이머를 켜자마자 수집될 수 있다. 프로그램 마감 80초, 서비스 시작 제한 85초·중지 3초, DB 연결·쿼리 각각 3초, 지점 준비 2초·보고서 6초다. 디렉터리 잠금으로 병렬 실행을 막고 실패한 요청은 자동 재시도하지 않는다.

운영 호스트에서 다음 조건을 먼저 확인한다.

1. `ipatlas` 서비스 계정과 `/opt/ipatlas/.venv/bin/python`이 준비돼 있고 서비스 계정이 소스와 가상환경을 수정할 수 없다. `/var/lib/ipatlas/probes`는 이 계정만 쓰며 웹 프로세스에서도 0600 파일을 읽을 수 있어야 한다.
2. 비밀 관리 도구로 `/etc/ipatlas/probes.env`를 root 전용(0600)으로 공급한다. `PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER`, 필요한 경우 `PGPASSFILE`·`SSL_CERT_FILE`을 둔다. 인증은 **버전 1**의 지점별 `IPATLAS_PROBE_<대문자 지점 ID>` 또는 **버전 2**의 `IPATLAS_COLLECTOR_PRIVATE_KEY` 중 해당 방식만 사용한다. 제공된 서비스 유닛은 이 환경 파일 하나만 읽으므로 버전 2에서는 앞서 생성한 수집기 키를 비밀 관리 도구로 이 파일에 포함한다. 웹 서비스에 이 파일을 연결하지 않는다. `ProtectHome`과 `PrivateTmp` 때문에 인증서·DB 소켓·인증 파일은 홈이나 임시 디렉터리가 아닌 서비스가 읽을 수 있는 경로에 둔다. DB 프로필과 `generation`이 포털과 같은지 확인한다.
3. 승인된 첫 수집과 포털 확인을 마친 다음에만 타이머를 활성화한다. 아래는 동명 유닛과 별도 스케줄러가 없는 **신규 설치** 예시다. 기존 설치는 덮어쓰지 말고 경로·계정·드롭인을 먼저 대조한다.

```sh
cd /opt/ipatlas
systemd-analyze verify ops/systemd/ipatlas-probes.service ops/systemd/ipatlas-probes.timer
sudo install -m 0644 ops/systemd/ipatlas-probes.service ops/systemd/ipatlas-probes.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ipatlas-probes.timer
systemctl list-timers --all ipatlas-probes.timer
systemctl show ipatlas-probes.service -p Result -p ExecMainStatus -p ExecMainStartTimestamp
```

첫 실행과 다음 실행의 시작 시각이 달라졌는지, 포털에서 수집 시작 시각이 바뀌는지 함께 확인한다. 단발 서비스는 정상 완료 후에도 `inactive`일 수 있다. 타이머 실패는 `systemctl is-failed ipatlas-probes.timer`로, 마지막 발행과 관측 공백은 독립된 `--status` 점검으로 구분한다. `--check`나 `--status`를 매 주기 `ExecStartPre`로 넣지 않는다. 일부 미할당 주소나 지난 장애가 다음 수집 전체를 막아서는 안 된다.

- 수집 성공 종료만으로는 모든 지점의 발행이나 서비스 정상을 보장하지 않는다. 스케줄러에서 비정상 종료와 파일 갱신 중단도 감시한다. 버전 2의 발행 단위는 VRF이며 한 VRF가 실패하기 전에 다른 VRF의 발행이 끝날 수 있다. 파일은 각각 DB 기준 수집 시작 후 210초에 만료된다.
- `missing`은 첫 파일 대기, `expired`는 만료, `invalid`는 형식·시각·권한·설정 불일치, `empty`는 현재 표시 대상 없음이다. `fresh`여도 개별 셀이 미확인일 수 있다. 지점 장애 시 게이트웨이 및 인증 → 지점 준비 상태 → 서비스 연결 결과 순으로 확인한다.
- 내릴 때는 `sudo systemctl disable --now ipatlas-probes.timer`로 새 실행을 막고, `systemctl is-active ipatlas-probes.service`로 진행 중인 수집의 종료를 확인한 뒤 웹에서 `--probe-dir`을 제거하고 재시작한다. 설정 이력은 유지한다. 지점 감시는 최신 파일만 사용하며 과거 추세·알림·장기 가용률은 제공하지 않는다.

## 격리 연동 시험

CheckNetwork 저장소에서 `make build`로 만든 바이너리의 절대 경로를 사용한다. IPAtlas 시험 의존성, 로컬 Docker 시험 이미지, `psql`, Playwright Chromium이 필요하다. 아래는 임시 DB·계정과 루프백을 사용하는 검증으로 실제 지점 배포가 아니다. 수집기 `--local-accounts`는 합성 계정 DB에서 루프백 지점·대상만 허용한다.

```sh
python -m contracts.check_v2
python -m unittest tests.probe_settings_view
IPATLAS_TEST_DOCKER=yes python -m unittest tests.test_probes tests.test_probe_transport tests.test_probe_access tests.test_probe_operations tests.test_probe_settings
python -m tests.probes_live /absolute/path/to/checknetwork-api --evidence /new/output/directory
```
