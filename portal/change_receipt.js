// One receipt and one approval clock per change dialog. The caller owns
// requests, session changes, publication and navigation after a role switch.
import {timeKey, utc} from './metrics.js';

export const actions = {ASSIGN: '할당', RESERVE: '예약', RELEASE: '반납', DELEGATE: '대역 위임',
  POOL_REGISTER: '상위 대역 등록', POOL_ALLOCATE: '부서 배정', POOL_SPLIT: '균등 분할', POOL_MERGE: '형제 구간 병합',
  POOL_HOLD: '예비 지정', POOL_UNHOLD: '예비 해제', POOL_RECLAIM: '대역 회수', POOL_TRANSFER: '부서 이관', POOL_MOVE: '대역 재배치',
  FINALIZE: '반납 확정', COMPENSATE: '반납 취소 · 보상 변경'};
export const transitionNotes = {
  RELEASE: '승인하면 기존 할당·예약을 종료하고 최소 24시간 동안 재사용을 차단합니다. 유예 후 별도 검증과 확정 승인이 필요합니다.',
  FINALIZE: '유예 기간, 최근 관측과 의존성을 다시 확인하고 승인 시 미할당으로 전환합니다.',
  COMPENSATE: '기존 이력을 지우지 않고 반납 전 상태를 새 구간으로 복원합니다. 후속 변경이나 원래 기한이 지난 경우 거절됩니다.',
};
const appliedNotes = {
  RELEASE: '반납 유예를 시작했습니다. 현재 상태와 재검증 시각은 주소 상세에서 확인하세요.',
  FINALIZE: '승인 당시 미할당으로 전환했습니다. 재사용 전 현재 원장을 확인하세요.',
  COMPENSATE: '반납 전 상태를 새 구간으로 복원했습니다. 이전 할당과 유예 이력은 그대로 남습니다.',
};
const statuses = {PREVIEW: '미리보기', PENDING: '승인 대기', APPLIED: '적용 완료'};

export function transitionNote(action, direct) {
  if (direct && action === 'RELEASE') return '반납하면 기존 할당·예약이 종료됩니다. 최소 24시간 유예 후 다시 검증하고 반납을 확정해야 합니다.';
  if (direct && action === 'FINALIZE') return '유예 기간, 최근 관측과 의존성을 다시 확인하고 미할당으로 전환합니다.';
  return transitionNotes[action] ?? '';
}

export function reservationNote(period, direct = false) {
  if (direct) return period.valid_from ? '시작 시각 전에 직접 적용하세요. 예약은 지정한 시각부터 시작됩니다.' :
    '직접 적용하면 예약이 바로 시작됩니다. 종료 시각을 확인하세요.';
  return period.valid_from ? '예약 시작 전까지 승인이 필요합니다. 승인 기한은 신청 후 최대 24시간입니다.' :
    '승인 즉시 예약이 시작됩니다. 종료 전까지 승인이 필요하며 승인 기한은 신청 후 최대 24시간입니다.';
}

export function mountChangeReceipt(diff, approve, {
  node, facts, requireData, integer, uuid, stamp, exactStamp, accountMode, rehearsal, isPublishing, remember,
}) {
  let approvalClock;

  function stopApprovalClock() {
    approvalClock?.stop();
    approvalClock = null;
    approve.hidden = true;
  }

  function trackApproval(result, timing, title, impact, {own, canApprove, onHandoff}) {
    const panel = node('div'), counter = node('strong'), notice = node('span');
    panel.id = 'approval-time';
    counter.setAttribute('role', 'timer');
    notice.setAttribute('role', 'status');
    panel.append(counter, notice);
    title.after(panel);
    const duration = Date.parse(result.expires_at) - Date.parse(result.as_of);
    const raw = timing.remaining;
    let timer, left;
    let lastNow = timing.startedAt, lastWall = timing.wallStart;
    function stop() {
      clearTimeout(timer);
      document.removeEventListener('visibilitychange', update);
    }
    function block(status, text) {
      stopApprovalClock();
      diff.querySelector('.change-next')?.remove();
      title.textContent = `${status} · ${impact}`;
      panel.dataset.state = 'blocked';
      counter.remove();
      notice.textContent = text;
    }
    // Count each interval once, starting with the round trip. Reset both
    // checkpoints even on rollback so it cannot mask a later suspension.
    function update() {
      clearTimeout(timer);
      const now = performance.now(), wall = Date.now();
      left -= Math.max(0, now - lastNow, wall - lastWall);
      lastNow = now;
      lastWall = wall;
      if (left <= 0) {
        block('기한 재확인', '표시 시간이 끝났습니다. 요청 ID로 처리 상태를 다시 조회하세요.');
        return false;
      }
      const seconds = Math.ceil(left / 1000);
      const digits = n => String(n).padStart(2, '0');
      const hours = Math.floor(seconds / 3600);
      const minutes = digits(Math.floor(seconds / 60) % 60);
      counter.textContent = `승인 기한까지 남은 시간 약 ${hours ? digits(hours) + ':' : ''}${minutes}:${digits(seconds % 60)}`;
      panel.dataset.state = seconds <= 60 ? 'soon' : 'open';
      timer = setTimeout(update, Math.ceil(left - (seconds - 1) * 1000));
      return true;
    }
    if (!utc(result.as_of) || !utc(result.expires_at) || duration < 0 || duration > 86_400_000 ||
        !/^(0|[1-9]\d{0,7})$/.test(raw) || Number(raw) > duration) {
      return block('기한 미확인', '승인 기한을 확인할 수 없습니다. 요청 ID로 다시 조회하세요.');
    }
    if (raw === '0') return block('기한 만료', '승인 기한 만료 · 적용하려면 새로 신청하세요.');
    if (own && onHandoff) {
      notice.textContent = '승인자 역할로 이 요청을 다시 조회합니다. 확인 후 직접 승인하세요.';
      const handoff = node('button', '승인자로 전환해 검토', 'primary');
      handoff.id = 'practice-review';
      handoff.onclick = () => {
        if (!handoff.isConnected || isPublishing() || approvalClock?.update !== update || !update()) return;
        onHandoff(result.change_id, result.requester);
      };
      notice.append(handoff);
    } else if (own) notice.textContent = !rehearsal && result.payload.ip ?
      '본인 승인 불가 · IP 신청·승인 → 내 신청에서 다시 볼 수 있습니다. 다른 승인자는 같은 VRF의 승인 대기에서 검토하세요.' :
      '본인 승인 불가 · 요청 ID를 복사해 다른 승인자에게 전달하세요.';
    left = Number(raw);
    approvalClock = {stop, update, panel};
    document.addEventListener('visibilitychange', update);
    if (update() && !own && canApprove) approve.hidden = false;
  }

  function beginApproval() {
    if (!approvalClock?.update()) return false;
    const {panel} = approvalClock;
    stopApprovalClock();
    panel.remove();
    return true;
  }

  function show(result, timing, context) {
    stopApprovalClock();
    const p = result.payload;
    requireData(Object.hasOwn(actions, p.action) && Object.hasOwn(statuses, result.status) &&
      integer(result.affected_count) && typeof result.diff_hash === 'string' && result.diff_hash.length &&
      (result.status === 'PREVIEW' || uuid.test(result.change_id)));
    const pool = p.action.startsWith('POOL_');
    if (Object.hasOwn(p, 'force')) {
      requireData(accountMode && p.force === 'MANUAL_UNUSED' && p.checks === 'ASSET_DNS_SECURITY' &&
        ['RELEASE', 'FINALIZE', 'POOL_RECLAIM'].includes(p.action) &&
        p.confirm_target === `${p.vrf}/${pool ? p.cidr : p.ip}` && typeof p.reason === 'string' && p.reason.trim());
    }
    const reservation = accountMode && p.action === 'RESERVE';
    if (reservation) {
      requireData(utc(result.as_of) && utc(p.valid_to) &&
        (!Object.hasOwn(p, 'valid_from') || (utc(p.valid_from) && timeKey(result.as_of) < timeKey(p.valid_from))) &&
        timeKey(p.valid_from ?? result.as_of) < timeKey(p.valid_to));
    }
    const displayTime = reservation ? exactStamp : stamp;
    const start = p.valid_from ?? (reservation && result.status === 'APPLIED' ? result.as_of : null);
    const impact = `${pool ? '대역 크기' : '영향'} ${result.affected_count}개`;
    const title = node('h3', `${statuses[result.status]} · ${impact}`);
    const times = {PREVIEW: '미리보기', PENDING: '신청', APPLIED: reservation && !context.direct ? '승인' : '적용'};
    const parts = [title, node('p', `${times[result.status]} 시각 · ${displayTime(result.as_of)}`), facts([
        ['작업', (p.force ? '강제 ' : '') + actions[p.action]], ['대상', `${p.vrf} · ${p.cidr || p.ip}`],
        ...(pool ? [['이름', p.name ?? '—'], ['기존 부서', p.from_department ?? '—'], ['이동 위치', p.destination ?? '—']]
          : [['용도', p.purpose ?? '—'], ['주소 버전', p.address_version ?? '—']]),
        ['대상 부서', p.department_code ?? (p.destination ? p.from_department : '—')],
        [reservation ? '예약 시작 (포함)' : '시작', start ? displayTime(start) : context.direct ? '직접 적용 시' : '승인 시'],
        [reservation ? '예약 종료 (제외)' : '종료', p.valid_to ? displayTime(p.valid_to) : '—'],
        ['정책 버전', p.policy_version],
        ['사유', p.reason], ['티켓', p.ticket],
        ...(context.direct ? [['작업자', result.requester], ['처리 방식', '1인 운영 · 직접 적용']] :
          [['요청자', result.requester], ['승인 만료', utc(result.expires_at) ? displayTime(result.expires_at) : '—']]),
        ['차이 해시', result.diff_hash],
      ])];
    if (p.force) parts.splice(1, 0, node('p', `강제 처리 · ${p.confirm_target} · 미사용 수동 확인. 관측 공백을 예외 처리하며 사용 이력은 보존합니다.`, 'release-step wait'));
    if (p.action === 'POOL_RECLAIM') parts.push(node('p', '회수 후 미배정 상태에서는 개별 IP 감사와 내 변경 목록에 해당 주소가 표시되지 않습니다. 회수 기록은 대역 변경 이력에서 확인하세요.', 'notice'));
    if (pool) parts.push(node('p', '대역 단위 변경입니다. 기존 원장은 보호되며 개인별 접근 권한과 개별 IP 할당은 별도입니다.', 'notice'));
    if (p.action === 'ASSIGN' || ['POOL_REGISTER', 'POOL_ALLOCATE'].includes(p.action)) {
      const next = {ASSIGN: '승인 시점에 사용 등록이 적용됐습니다. 신청자는 주소 탐색에서 사용 부서와 용도를 확인할 수 있습니다.',
        POOL_REGISTER: '관리 대역이 등록됐습니다. 신청자는 IP 자원 관리를 새로고침한 뒤 부서 배정을 진행할 수 있습니다.',
        POOL_ALLOCATE: '부서 배정이 적용됐습니다. 신청자는 IP 자원 관리에서 배정된 대역을 선택해 IP 사용 등록을 시작할 수 있습니다.'};
      const directNext = {ASSIGN: 'IP 사용 등록을 마쳤습니다. 주소 상세에서 용도를 확인하세요.',
        POOL_REGISTER: '관리 대역을 등록했습니다. 부서 배정으로 이어가세요.',
        POOL_ALLOCATE: '부서 배정을 마쳤습니다. IP 사용 등록에서 주소를 선택하세요.'};
      const note = context.direct ? (result.status === 'APPLIED' ? directNext[p.action] : '아직 적용 전입니다. 대상과 입력 내용을 확인하세요.') :
        result.status === 'APPLIED' ? next[p.action] : result.status === 'PREVIEW' ?
        '아직 신청 전입니다. 대상과 입력 내용을 확인하세요.' : '아직 적용되지 않았습니다. 승인자가 요청을 검토해야 합니다.';
      parts.splice(1, 0, node('p', note, 'change-next'));
    }
    if (reservation) parts.push(node('p', result.status === 'APPLIED' ?
      '예약 일정을 등록했습니다. 현재 상태는 주소 탐색에서 새로고침해 확인하세요.' : reservationNote(p, context.direct), 'notice'));
    const note = result.status !== 'APPLIED' ? transitionNote(p.action, context.direct) :
      context.direct && p.action === 'FINALIZE' ? '미할당으로 전환했습니다. 재사용 전 현재 원장을 확인하세요.' : appliedNotes[p.action];
    if (note) parts.push(node('p', note, 'notice'));
    if (p.checks === 'ASSET_DNS_SECURITY') parts.push(node('p', '의존 자산·DNS·보안 정책 확인 완료'));
    if (p.release_id) parts.push(node('p', `원반납 요청 ${p.release_id}`));
    if (result.change_id) {
      const receipt = node('code', result.change_id);
      receipt.id = 'receipt';
      parts.push(node('strong', context.direct ? '변경 ID ' : '요청 ID '), receipt);
      remember(result.change_id);
    }
    if (p.action === 'DELEGATE') parts.push(node('p', '더 긴 대역과 개별 지정은 유지합니다. 영향 수는 조회 필터와 무관합니다.'));
    if (result.status === 'APPLIED') {
      parts.push(node('p', `감사 번호 ${result.audit_id}`));
      if (context.onReturn) {
        const back = node('button', `신청자(${result.requester})로 돌아가기`, 'primary');
        back.id = 'practice-return';
        back.onclick = () => {
          if (back.isConnected && !isPublishing()) context.onReturn(result.requester, p, pool);
        };
        parts.splice(1, 0, back);
      }
    } else if (!context.writable) parts.push(node('p', '읽기 전용입니다. 요청과 승인은 비활성 상태입니다.'));
    diff.replaceChildren(...parts);
    if (result.status === 'PENDING') trackApproval(result, timing, title, impact, context);
    diff.focus();
  }

  return {show, stop: stopApprovalClock, beginApproval};
}
