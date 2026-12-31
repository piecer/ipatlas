# 지점 감시 · CheckNetwork 연동

**현황 및 분석 → 지점 감시**에서 현재 VRF의 서비스와 지점별 TCP 결과를 확인한다. 선택한 IP로 좁히거나 주소 탐색에서 현재 할당 주소의 감시 화면으로 이동할 수 있다. 목록은 전체 IP 사용률이 아니다. 운영자가 명시한 서비스 중 현재 관리망 안에서 `ASSIGNED`이고 이력이 완전하며 로그인 계정이 읽을 수 있는 것만 포함한다. 등록된 서비스가 없거나 접근할 수 없으면 비어 있다.

‘30초 자동 조회’를 켜면 현재 화면이 보이는 동안 중앙의 저장 결과만 주기적으로 읽는다. 탭이 숨겨지면 멈추며, VRF나 IP를 바꾸거나 다른 화면으로 이동하면 선택이 해제된다. 자동 조회는 로그인 유휴 시간을 연장하지 않는다. 수집 주기와 화면 조회 주기는 별개다.

## 운영 구조

- 지점마다 기존 CheckNetwork API 한 개를 배치한다. 지점은 하나의 VRF로 라우팅을 제한한다. `ready`는 API 준비, `limited`는 경로 추적 미지원이지만 TCP 점검 가능, `not_ready`는 시작·종료 중이다. 준비 확인과 TCP 결과 전송을 별도로 처리하므로 준비 상태가 양호해도 보고서가 거부될 수 있다.
- 중앙의 Linux 단발 수집기 `ops.probes`가 목록과 PostgreSQL 원장을 읽고, 지점별 `/readyz` 확인 후 같은 VRF의 허용 서비스만 `/api/v1/reports`로 확인한다. `127.0.0.1`을 운영 대상 IP로 등록하면 중앙이 아닌 지점 자신을 가리키므로 운영 프로필에서는 거부한다. CIDR·호스트명·URL 경로·동적 포트 목록·리다이렉트는 지원하지 않는다.
- 수집기는 로컬 전용 디렉터리의 `latest.json`을 원자적으로 교체한다. 웹 서버는 이 파일과 원장만 읽는다. **조회·새로고침으로 진단을 실행하지 않는다.** 게이트웨이 주소, 인증 정보, 원격 오류문, 원본 보고서는 브라우저로 보내지 않는다. 기본값은 비활성이다. 시범·연습·일반 합성 데이터 모드는 지원하지 않는다.
- `ok`는 TCP 연결 성립, `failed`는 연결 실패 또는 검사 제한시간 초과다. 제한시간은 연결 시도 전에도 끝날 수 있다. `unknown`은 측정값이 없거나 신뢰할 수 없다는 뜻이다. 지점 연결 불가·인증 거부·응답 오류·실행 용량 부족·수집 만료를 대상 장애로 세지 않는다. 지연값 0 ms와 미측정을 구별한다.
- 지점별로 원장 ID·주소 버전·정책 버전·유효 시작·부서와 주소를 고정한다. 로그인 계정의 현재 네트워크·부서 읽기 권한을 다시 검사하고 재할당 전 관측은 지연값과 함께 제외한다. 기존 `SEEN / QUIET / UNKNOWN`이나 반납 판단에는 주입하지 않는다. 별도 패킷 수집원에서도 점검 트래픽을 사용 증거로 세지 않도록 필터링한다.

## 설정과 기동

먼저 [전용 계정 DB와 HTTPS 포털](Account-Login.md)을 준비한다. 설치한 포털과 수집기가 같은 DB를 가리켜야 한다. 수집기는 해당 DB의 계정 프로필, VRF, 원장과 관련 이력을 읽을 수 있는 전용 OS/DB 계정으로 실행한다. 수집기 자체는 DB 읽기 전용 트랜잭션만 사용한다. 웹 역할·DB 권한·로그인 정책을 추가로 부여하지 않는다.

운영자가 허용한 IP:포트와 Probe만 등록한다. 지점 앞의 HTTPS 게이트웨이는 **중앙 발신지 제한, 인증 및 대상별 송신 ACL**을 적용하고 `GET /readyz`, `POST /api/v1/reports`만 통과시킨다. 프라이빗 주소용 CheckNetwork는 격리망의 루프백에 두고 인증 게이트웨이가 Bearer를 검증한다. `trusted-local` 자체를 공인망에 열지 않는다. CheckNetwork `public` 모드는 사설 주소를 차단하며 이 제한을 해제하지 않는다. 인증서는 지정한 지점 IPv4의 IP SAN을 포함해야 한다. 기본 CA 또는 수집기 전용 `SSL_CERT_FILE`로 검증한다.

예시 경로는 `/var/lib/ipatlas/probes/config.json`이다. 아래 예시 주소는 문서용이며 실제 운영자의 승인 목록으로 바꾼다. 디렉터리는 신뢰하는 동일 OS 계정에서만 읽고 쓰도록 0700, 파일은 0600으로 둔다. 웹 서비스에서는 가능하면 읽기 전용 마운트로 제공한다. 별도 설치·복구·설정 교체 시마다 `generation`을 새 값으로 바꾸고 포털을 재기동한다. DB 복제본 간에 파일을 공유하거나 예전 설정과 파일을 함께 복원하지 않는다.

```json
{
  "version": 1,
  "generation": "initial-01",
  "sites": [
    {"id": "seoul", "name": "서울 본사", "vrf": "core", "origin": "https://192.0.2.10:8443"},
    {"id": "busan", "name": "부산 지사", "vrf": "core", "origin": "https://192.0.2.11:8443"}
  ],
  "services": [{"vrf": "core", "ip": "10.10.10.2", "port": 443}]
}
```

지점·서비스는 각각 1~8개, 지점 ID는 소문자 영문으로 시작하는 영문 소문자·숫자·밑줄 32자 이내다. 지점명은 표시 가능한 1~40자, `generation`은 영숫자·`_`·`-` 1~64자다. ID·지점 주소·서비스 키는 중복할 수 없으며 VRF별로 양쪽 목록이 모두 필요하다. 각 서비스는 같은 VRF의 모든 등록 지점과 조합된다. `config.json`은 16 KiB, `latest.json`은 64 KiB 이하이다.

수집기에만 `IPATLAS_PROBE_<대문자 지점 ID>` 환경 변수를 비밀 관리 도구로 전달한다. 예시에서는 `IPATLAS_PROBE_SEOUL`과 `IPATLAS_PROBE_BUSAN`이다. 16~512자의 Bearer 토큰을 사용하고 설정·CLI 인자·웹 환경·저장소에 값을 남기지 않는다. 자격 증명 하나라도 없으면 실행을 시작하지 않는다. DB 접속 설정은 기존 IPAtlas PostgreSQL 실행 환경을 사용한다.

### 가동 전 확인

수집기용 비밀과 DB 설정이 주입된 **전용 실행 환경**에서 다음 명령을 한 줄씩 실행한다. `--check`는 목록, 지점별 인증 정보 형식, 계정 DB 프로필과 현재 할당을 읽는다. `--status`는 지점 인증 정보 없이도 기존 결과와 현재 할당을 대조한다. 두 옵션 모두 DB 조회는 하지만 **지점 HTTP 요청이나 파일 발행은 하지 않는다**. 전용 운영자용 집계이며 로그인 사용자의 화면과 달리 모든 구성 VRF를 합산한다. `--check` 성공만으로 지점 인증이나 실제 연결, 파일 쓰기 권한까지 확인한 것은 아니다.

```sh
python -m ops.probes --probe-dir /var/lib/ipatlas/probes --check
# 첫 점검이 통과하고 실제 지점 점검이 승인된 경우에만 한 번 수집한다.
python -m ops.probes --probe-dir /var/lib/ipatlas/probes
python -m ops.probes --probe-dir /var/lib/ipatlas/probes --status
```

| 종료 코드 | `--check` | `--status` |
|---|---|---|
| 0 | 모든 설정 쌍이 현재 할당과 일치 | 모든 설정 쌍에 유효한 TCP 성공 결과가 있음 |
| 1 | 설정·인증 정보 형식·DB 등 실행 오류 | 설정·DB 등 실행 오류 |
| 2 | 잘못된 명령행 | 잘못된 명령행 |
| 3 | 미할당·범위 밖 등으로 일부 또는 전체 제외 | 미수집·손상·만료·미확인 또는 현재 할당에서 제외된 쌍 존재 |
| 4 | 해당 없음 | 모든 쌍에 유효한 결과가 있지만 TCP 실패가 있음 |

`configured`는 같은 VRF의 지점과 서비스 조합 수, `eligible`은 현재 원장으로 승인된 조합 수다. `ok + failed + unknown = eligible`이다. 실패와 미확인이 함께 있으면 종료 코드 3을 우선하고 `failed`도 확인한다. `limited`는 경로 추적에만 해당하므로 TCP 결과가 모두 성공이면 코드 0이 가능하다. 수집 명령 자체의 코드 0은 서비스 성공이 아니라 파일 발행 성공이다.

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
2. 비밀 관리 도구로 `/etc/ipatlas/probes.env`를 root 전용(0600)으로 공급한다. `PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER`, 필요한 경우 `PGPASSFILE`·`SSL_CERT_FILE`, 지점별 인증 변수만 둔다. 웹 서비스에 이 파일을 연결하지 않는다. `ProtectHome`과 `PrivateTmp` 때문에 인증서·DB 소켓·인증 파일은 홈이나 임시 디렉터리가 아닌 서비스가 읽을 수 있는 경로에 둔다. DB 프로필과 `generation`이 포털과 같은지 확인한다.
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

- 수집 성공 종료는 **발행 완료**이지 모든 서비스가 정상이라는 뜻이 아니다. 스케줄러에서 비정상 종료와 파일 갱신 중단도 감시한다. 개별 지점 장애는 다른 지점과 함께 발행한다. 수집 자체가 실패하면 마지막 완전한 파일만 남고 DB 기준 수집 시작 후 210초에 만료된다.
- `missing`은 첫 파일 대기, `expired`는 만료, `invalid`는 형식·시각·권한·설정 불일치, `empty`는 현재 표시 대상 없음이다. `fresh`여도 개별 셀이 미확인일 수 있다. 지점 장애 시 게이트웨이 및 인증 → 지점 준비 상태 → 서비스 연결 결과 순으로 확인한다.
- 내릴 때는 `sudo systemctl disable --now ipatlas-probes.timer`로 새 실행을 막고, `systemctl is-active ipatlas-probes.service`로 진행 중인 수집의 종료를 확인한 뒤 웹에서 `--probe-dir`을 제거하고 재시작한다. 원장 마이그레이션은 없다. 최신 파일 한 개만 사용하며 과거 추세·알림·장기 가용률은 제공하지 않는다.

## 격리 연동 시험

CheckNetwork 저장소에서 `make build`로 만든 바이너리의 절대 경로를 사용한다. IPAtlas 시험 의존성, 로컬 Docker 시험 이미지, `psql`, Playwright Chromium이 필요하다. 아래는 임시 DB·계정과 루프백을 사용하는 검증으로 실제 지점 배포가 아니다. 수집기 `--local-accounts`는 합성 계정 DB에서 루프백 지점·대상만 허용한다.

```sh
python -m contracts.check_v2
IPATLAS_TEST_DOCKER=yes python -m unittest tests.test_probes tests.test_probe_transport tests.test_probe_access tests.test_probe_operations
python -m tests.probes_live /absolute/path/to/checknetwork-api --evidence /new/output/directory
```
