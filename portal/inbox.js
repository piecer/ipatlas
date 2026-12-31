// A list is a snapshot, never an approval receipt. The dialog owns transport,
// cancels list and detail on the same channel, and re-reads each selection.
import {timeKey, utc} from './metrics.js';

const kinds = ['ASSIGN', 'RESERVE', 'RELEASE', 'FINALIZE', 'COMPENSATE'];
const states = {PENDING: '승인 대기', APPLIED: '적용 완료', EXPIRED: '기한 만료'};

export function mountInbox(root, {session, vrf, api, begin, select, node, stamp, actions, uuid, validIP, requireData}) {
  const picker = node('select');
  picker.id = 'inbox-vrf';
  picker.append(...session.vrfs.map(v => new Option(v, v)));
  picker.value = vrf;
  const filter = node('label', '목록 VRF');
  filter.append(picker);
  const bar = node('div', '', 'inbox-tools');
  const status = node('p'), items = node('ol');
  status.id = 'inbox-status';
  status.setAttribute('role', 'status');
  status.tabIndex = -1;
  items.id = 'inbox-items';
  const mine = node('button', session.single_operator ? '내 변경' : '내 신청'), review = node('button', '승인 대기'), next = node('button', '다음 페이지');
  review.hidden = session.single_operator === true;
  mine.id = 'inbox-mine';
  review.id = 'inbox-review';
  next.id = 'inbox-next';
  bar.append(filter, mine, review);
  root.replaceChildren(bar, node('small', session.single_operator ? '개별 IP 변경만 표시합니다. 대역 변경은 IP 자원 관리에서 확인하세요.' :
    '개별 IP 신청만 표시합니다. 항목을 선택하면 상세 내용을 다시 조회합니다.'),
    status, items, next);
  root.hidden = false;
  root.disabled = false;

  function allowed(action) {
    return session.actions.includes(action) && (!session.grants ||
      session.grants.some(g => g.vrf === picker.value && g.actions.includes(action)));
  }
  function reset() {
    items.replaceChildren();
    status.textContent = '';
    next.hidden = true;
    next.onclick = null;
    mine.disabled = !allowed('request');
    review.disabled = !allowed('approve');
    for (const button of [mine, review]) button.setAttribute('aria-pressed', 'false');
    if (mine.disabled && review.disabled) status.textContent = '이 VRF에는 신청·승인 권한이 없습니다. 다른 VRF를 선택하세요.';
  }

  function load(box, cursor, restarted = false) {
    if (!picker.isConnected || root.disabled || !allowed(box === 'mine' ? 'request' : 'approve')) return;
    begin();
    const current = picker.value, control = box === 'mine' ? mine : review;
    control.setAttribute('aria-pressed', 'true');
    status.textContent = session.single_operator ? '개별 IP 변경을 조회하고 있습니다.' : '개별 IP 신청을 조회하고 있습니다.';
    if (cursor) status.focus();
    const params = {vrf: current, box};
    if (cursor) params.cursor = cursor;
    api('change', 'changes', params, data => {
      const rows = data.items, token = data.next_cursor;
      requireData(data.vrf === current && data.box === box && utc(data.as_of) && Array.isArray(rows) &&
        rows.length <= 20 && (token === null || (rows.length === 20 && typeof token === 'string' &&
          /^[A-Za-z0-9_-]{43}$/.test(token) && token !== cursor)));
      const ids = new Set();
      const entries = rows.map(row => {
        requireData(typeof row.change_id === 'string' && uuid.test(row.change_id) && !ids.has(row.change_id) &&
          validIP(row.ip) && kinds.includes(row.action) && typeof row.requester === 'string' &&
          (!Object.hasOwn(row, 'force') || (row.force === 'MANUAL_UNUSED' && ['RELEASE', 'FINALIZE'].includes(row.action))) &&
          /^[a-z][a-z0-9_-]{0,31}$/.test(row.requester) && utc(row.requested_at) && utc(row.expires_at) &&
          timeKey(row.requested_at) <= timeKey(data.as_of) && timeKey(row.requested_at) < timeKey(row.expires_at) &&
          (row.status === 'APPLIED' || row.status === (timeKey(row.expires_at) <= timeKey(data.as_of) ? 'EXPIRED' : 'PENDING')) &&
          (box === 'mine' ? row.requester === session.subject : row.requester !== session.subject && row.status === 'PENDING'));
        ids.add(row.change_id);
        const entry = node('li'), button = node('button');
        button.dataset.status = row.status;
        button.append(node('strong', `${row.ip} · ${row.force ? '강제 ' : ''}${actions[row.action]}`), node('span', states[row.status]),
          node('small', `${row.requester} · ${session.single_operator ? '변경' : '신청'} ${stamp(row.requested_at)}`), node('code', row.change_id));
        button.onclick = () => {
          if (button.isConnected && !root.disabled) select(row, current);
        };
        entry.append(button);
        return entry;
      });
      items.replaceChildren(...entries);
      const count = rows.length ? `이번 페이지 ${rows.length}건` : '표시할 요청이 없습니다.';
      status.textContent = (restarted ? '목록이 변경되어 처음부터 조회했습니다. ' : '') +
        `${current} · ${control.textContent} · ${count} · ${stamp(data.as_of)} 기준`;
      next.hidden = !token;
      if (token) next.onclick = () => load(box, token);
    }, (error, code) => {
      if (cursor && code === 'CURSOR_STALE') return load(box, null, true);
      status.textContent = error + ' 목록 버튼을 눌러 다시 조회하세요.';
    });
  }
  picker.onchange = () => { if (picker.isConnected && !root.disabled) begin(); };
  mine.onclick = () => load('mine');
  review.onclick = () => load('review');
  reset();
  return {reset};
}
