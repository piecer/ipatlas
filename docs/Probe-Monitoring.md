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

```sh
python -m ops.probes --probe-dir /var/lib/ipatlas/probes
python -m ops.accounts serve --origin https://atlas.example.internal:8443 \
  --cert /etc/ipatlas/server.crt --key /etc/ipatlas/server.key \
  --probe-dir /var/lib/ipatlas/probes
```

웹 서버의 기존 인자를 유지하고 `--probe-dir`만 추가해도 된다. `--enable-writes`는 감시에 필요하지 않다. 기존 1인 운영 계정은 새로 로그인한 뒤 임시 원장 범위로 조회한다. 일반 권한 관리 전용 계정에는 주소 읽기 권한이 없다. `GET /api/v2/session`의 `probes: true`는 화면 사용 가능 여부다. `GET /api/v2/probes?vrf=core` 또는 `&ip=10.10.10.2`는 인증된 현재 범위만 반환한다.

## 주기 운영과 장애 대응

수집기를 중앙 한 곳에서만 실행한다. 예를 들어 별도 `Type=oneshot` 서비스에 `WorkingDirectory`를 IPAtlas 설치 경로로, `ExecStart`를 가상환경 Python의 위 수집 명령으로 지정한다. 서비스에는 `TimeoutStartSec=85s`, `TimeoutStopSec=3s`, `UMask=0077`을 적용한다. 대응하는 timer는 `OnBootSec=15s`, `OnUnitActiveSec=90s`, `AccuracySec=1s`로 구성한다. 병렬 실행은 디렉터리 잠금으로 거부한다. 프로그램 전체 제한은 80초, 연결과 DB 쿼리는 각 3초, 지점 준비 2초·보고서 6초다. 네트워크 오류 시 자동 재전송하지 않는다.

- 수집 성공 종료는 **발행 완료**이지 모든 서비스가 정상이라는 뜻이 아니다. 스케줄러에서 비정상 종료와 파일 갱신 중단도 감시한다. 개별 지점 장애는 다른 지점과 함께 발행한다. 수집 자체가 실패하면 마지막 완전한 파일만 남고 DB 기준 수집 시작 후 210초에 만료된다.
- `missing`은 첫 파일 대기, `expired`는 만료, `invalid`는 형식·시각·권한·설정 불일치, `empty`는 현재 표시 대상 없음이다. `fresh`여도 개별 셀이 미확인일 수 있다. 지점 장애 시 게이트웨이 및 인증 → 지점 준비 상태 → 서비스 연결 결과 순으로 확인한다.
- 내릴 때는 타이머를 중단하고 수집기 종료를 확인한 뒤 웹에서 `--probe-dir`을 제거한다. 원장 마이그레이션은 없다. 최신 파일 한 개만 사용하며 과거 추세·알림·장기 가용률은 제공하지 않는다.

## 격리 연동 시험

CheckNetwork 저장소에서 `make build`로 만든 바이너리의 절대 경로를 사용한다. IPAtlas 시험 의존성, 로컬 Docker 시험 이미지, `psql`, Playwright Chromium이 필요하다. 아래는 임시 DB·계정과 루프백을 사용하는 검증으로 실제 지점 배포가 아니다. 수집기 `--local-accounts`는 합성 계정 DB에서 루프백 지점·대상만 허용한다.

```sh
python -m contracts.check_v2
IPATLAS_TEST_DOCKER=yes python -m unittest tests.test_probes tests.test_probe_transport tests.test_probe_access
python -m tests.probes_live /absolute/path/to/checknetwork-api --evidence /new/output/directory
```
