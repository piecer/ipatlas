// Local synthetic broker: no role, group, password or identity input from the page.
const $ = id => document.getElementById(id);
const reasons = {
  DEPARTMENT: '담당 부서 차이', ALLOCATION: '할당 상태 차이', ALLOCATION_AND_DEPARTMENT: '부서 및 상태 차이',
  ONLY_SOURCE: '기존 원장에만 있음', ONLY_LEDGER: '대조 가능한 원천 행 없음',
  DUPLICATE_KEY: '중복 주소', OUT_OF_SCOPE: '범위 외', INVALID_IP: '주소 오류',
  INVALID_ALLOCATION: '상태 오류', MISSING_DEPARTMENT: '부서 누락', UNKNOWN_DEPARTMENT: '미등록 부서',
};

export function startPilot({api, connect, reset, node, stamp, jump}) {
  let bearer, timer;
  // Never put pilot addresses or filters in URLs. History entries hold only
  // navigation state, tagged with a non-credential id that retires on logout.
  let epoch, resume;
  function save(query, push, session) {
    if (!epoch || !session) return;
    const {subject, revision} = session;
    const current = history.state;
    if (current?.epoch === epoch && current.subject === subject && current.revision === revision && current.query === query) return;
    history[push ? 'pushState' : 'replaceState']({epoch, subject, revision, query}, '', location.pathname);
  }
  function restore(session) {
    const previous = resume ?? history.state;
    resume = null;
    if (epoch && previous?.epoch === epoch && previous.subject === session.subject && previous.revision === session.revision) {
      return previous.query;
    }
    history.replaceState(null, '', location.pathname);
    return '';
  }
  const entry = $('pilot-entry'), panel = $('pilot-status'), login = $('pilot-login'), logout = $('pilot-logout');
  const headers = () => bearer ? {Authorization: bearer} : {};
  const empty = () => {
    panel.hidden = true;
    panel.open = false;
    panel.replaceChildren();
  };
  function end(message, preserveEntry = false) {
    clearTimeout(timer);
    bearer = null;
    epoch = resume = null;
    reset();
    empty();
    if (preserveEntry !== true) history.replaceState(null, '', location.pathname);
    logout.hidden = true;
    entry.hidden = login.disabled = false;
    document.querySelector('.toolbar').hidden = true;
    $('message').textContent = message;
  }
  login.onclick = () => {
    login.disabled = true;
    $('message').textContent = '시험 사용자 확인 중…';
    const nonce = [...crypto.getRandomValues(new Uint8Array(32))].map(n => n.toString(16).padStart(2, '0')).join('');
    api('ticket', 'pilot/ticket', null, grant => {
      if (typeof grant.ticket !== 'string' || !grant.ticket) throw new Error('Invalid ticket');
      api('exchange', 'pilot/exchange', null, result => {
        if (typeof result.session !== 'string' || !result.session || result.expires_in !== 900) throw new Error('Invalid session');
        bearer = 'Bearer ' + result.session;
        epoch = resume?.epoch || crypto.randomUUID();
        timer = setTimeout(() => end('세션이 만료됐습니다. 다시 연결하세요.'), result.expires_in * 1000);
        entry.hidden = true;
        logout.hidden = false;
        connect();
      }, end, {nonce, ticket: grant.ticket});
    }, end, {nonce});
  };
  function revoke() {
    return fetch('/api/v2/pilot/logout', {method: 'POST', cache: 'no-store', redirect: 'error', keepalive: true,
      headers: {...headers(), 'Content-Type': 'application/json'}, body: '{}', signal: AbortSignal.timeout(8000)});
  }
  logout.onclick = () => {
    // Capture the authenticated request first, then retire every pending read immediately.
    const request = revoke();
    end('세션을 종료하고 있습니다.');
    login.disabled = true;
    request.then(response => {
      if (!response.ok && response.status !== 401) throw new Error('Logout not confirmed');
      $('message').textContent = '로그아웃했습니다.';
    }).catch(() => {
      $('message').textContent = '이 화면의 인증 정보는 지웠지만 서버 세션 종료는 확인하지 못했습니다.';
    }).finally(() => { login.disabled = false; });
  };

  function render(data) {
    if (data.vrf !== 'core' || data.cidr !== '10.10.10.0/24' || !Number.isInteger(data.visible) ||
        !Number.isInteger(data.uncovered) || data.uncovered < 0 || data.visible < data.uncovered || data.visible > 256) {
      throw new Error('Invalid pilot summary');
    }
    const title = node('summary', `core · 조회 ${data.visible}개 · 수집 공백 ${data.uncovered}개 · ` +
      (data.comparison ? `원장 차이 ${data.comparison.issues.length}건` : '전체 대조 비공개'));
    const columns = node('div'), team = node('article'), audit = node('article');
    team.append(node('h3', '현재 조직도 · 허용 범위'));
    const names = new Map(data.departments.map(d => [d.code, d.name]));
    for (const d of data.departments) {
      const prefix = names.has(d.parent_code) ? `${names.get(d.parent_code)} › ` : '';
      team.append(node('p', `${prefix}${d.name} (${d.code})`));
    }
    audit.append(node('h3', '기존 원장 전수 대조'));
    const report = data.comparison;
    if (report) {
      audit.append(node('p', `원천 ${report.source_rows}행 · 등록 ${report.ledger_rows}개 · 일치 ${report.matched}건 · 격리 ${report.rejected}건`));
      audit.append(node('p', Object.entries(report.quarantine).map(([code,n]) => `${reasons[code]} ${n}행`).join(' · ')));
      for (const issue of report.issues) {
        const button = node('button', `${issue.ip} · ${reasons[issue.reason]}`);
        button.dataset.ip = issue.ip;
        button.onclick = () => { panel.open = false; jump(issue.ip); };
        audit.append(button);
      }
    } else audit.append(node('p', '전체 시범 대역 조회 권한이 필요한 항목입니다.'));
    columns.append(audit, team);
    panel.classList.toggle('gap', data.uncovered > 0);
    panel.replaceChildren(title, node('p', `${stamp(data.as_of)} · 지도 필터와 별개로 현재 허용 범위를 집계합니다. 수집 공백은 미사용으로 판단하지 않습니다.`), columns);
    panel.hidden = false;
  }
  function status() {
    api('pilot-status', 'pilot/status', null, render, message => {
      panel.replaceChildren(node('summary', '현재 대조 상태를 확인할 수 없습니다. ' + message));
      panel.classList.add('gap');
      panel.hidden = false;
    });
  }
  const reloading = performance.getEntriesByType('navigation')[0]?.type === 'reload';
  const previous = reloading ? history.state : null;
  window.addEventListener('pagehide', () => {
    // Best effort on document retirement; the server still enforces its own expiry.
    if (bearer) revoke().catch(() => {});
    end('다시 연결하세요.', true);
  });
  end('');
  resume = previous;
  return {headers, status, empty, end, save, restore};
}
