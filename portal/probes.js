import {micros, utc} from './metrics.js';

// Load neither asset in profiles without monitoring. Wait for the phone layout before painting.
await new Promise((resolve, reject) => {
  const link = document.createElement('link');
  link.rel = 'stylesheet';
  link.href = '/probes.css';
  link.onload = resolve;
  link.onerror = reject;
  document.head.append(link);
});

const snapshots = {
  fresh: '수집 결과 유효', expired: '결과 만료 · 새로고침으로 다시 확인하세요.',
  missing: '아직 수집된 결과가 없습니다.', invalid: '저장된 결과를 확인할 수 없습니다.',
  empty: '조회할 수 있는 등록 서비스가 없습니다.',
};
const readiness = {
  ready: '준비됨', limited: 'TCP 검사 가능 · 경로 추적 불가', not_ready: '준비 안 됨', offline: '응답 없음',
  denied: '인증 거부', invalid: '응답 오류', unknown: '준비 상태 미확인',
};
const failures = {connection_failed: '연결 실패', timeout: '검사 제한시간 초과'};
const sources = {match: '출발지 일치', mismatch: '출발지 불일치', unknown: '출발지 미확인'};
const unknowns = {
  no_sample: '측정값 없음', expired: '결과 만료', not_ready: '지점 준비 안 됨', offline: '지점 응답 없음',
  denied: '인증 거부', invalid: '결과 오류', unavailable: '측정 불가',
};
const member = (labels, key) => typeof key === 'string' && Object.hasOwn(labels, key);
const bounded = (n, max) => Number.isInteger(n) && n >= 0 && n <= max;

// Reject the whole matrix before publishing a partial or misaligned result.
function validate(data, {vrf, ip, validIP, inScope, canInspect, requireData}) {
  const {snapshot, sites, services, collected_at, remaining_ms} = data;
  const fresh = snapshot === 'fresh', empty = snapshot === 'empty';
  requireData(data.vrf === vrf && utc(data.as_of) && member(snapshots, snapshot) &&
    bounded(remaining_ms, 210000) && (remaining_ms > 0) === fresh);
  requireData(fresh || snapshot === 'expired' ? utc(collected_at) && micros(collected_at) <= micros(data.as_of) : collected_at === null);
  for (const list of [sites, services]) requireData(Array.isArray(list) && list.length <= 8 && (list.length === 0) === empty);
  const ids = new Set(), targets = new Set();
  for (const {id, name, state, local_cidr} of sites) {
    requireData(typeof id === 'string' && /^[a-z][a-z0-9_]{0,31}$/.test(id) && !ids.has(id) &&
      typeof name === 'string' && /^[\p{L}\p{M}\p{N}\p{P}\p{S} ]{1,40}$/u.test(name) && name.trim() &&
      member(readiness, state) && (fresh || state === 'unknown'));
    if (local_cidr !== undefined) requireData(snapshot !== 'invalid' && canInspect(local_cidr));
    ids.add(id);
  }
  for (const service of services) {
    const {ip: address, port, observations} = service;
    requireData(validIP(address) && inScope(address) && (!ip || address === ip) && bounded(port, 65535) && port > 0 &&
      !targets.has(`${address}:${port}`) && Array.isArray(observations) && observations.length === sites.length);
    targets.add(`${address}:${port}`);
    observations.forEach(({site, outcome, latency_ms, reason, source_check}, index) => {
      requireData(site === sites[index].id);
      if (sites[index].local_cidr === undefined) requireData(source_check === undefined);
      else requireData(member(sources, source_check) && (outcome === 'ok' || source_check === 'unknown'));
      if (outcome === 'unknown') requireData(latency_ms === null && member(unknowns, reason));
      else requireData(fresh && ['ready', 'limited'].includes(sites[index].state) && bounded(latency_ms, 60000) &&
        (outcome === 'ok' ? reason === 'connected' : outcome === 'failed' && member(failures, reason)));
    });
  }
}

function locations({sites, services, vrf}, {node, localLink}, expired) {
  const panel = node('section', '', 'probe-locations');
  const title = node('h3', 'RevealNetwork 설치 위치 검토');
  title.id = 'probe-location-title';
  panel.setAttribute('aria-labelledby', title.id);
  const top = node('div', '', 'probe-top'), cards = node('div', '', 'probe-cards');
  top.append(title, node('span', `등록 VRF · ${vrf}`));
  panel.append(top, cards);
  let mismatch = false;
  sites.forEach(({id, name, local_cidr}, index) => {
    const card = node('article'), head = node('div', '', 'probe-top');
    head.append(node('strong', name), node('small', id));
    card.append(head);
    cards.append(card);
    if (!local_cidr) {
      card.append(node('small', '설치망 정보 없음 · 등록 설정과 대역 조회 권한을 확인하세요.'));
      return;
    }
    const count = {match: 0, mismatch: 0, unknown: 0};
    for (const row of services) count[expired ? 'unknown' : row.observations[index].source_check]++;
    const result = count.mismatch ? 'mismatch' : !count.match ? 'unknown' : count.unknown ? 'partial' : 'match';
    mismatch ||= result === 'mismatch';
    card.dataset.review = result;
    head.append(node('b', result === 'partial' ? '일부 일치' : sources[result]));
    const network = node('div', '등록 로컬망 '), link = localLink(local_cidr);
    link.dataset.service = `network:${id}:${local_cidr}`;
    network.append(link);
    card.append(network, node('small', `일치 ${count.match} · 불일치 ${count.mismatch} · 미확인 ${count.unknown}`));
  });
  if (mismatch) panel.append(node('p', '등록망 밖에서 출발한 연결이 있습니다. 해당 지점의 인터페이스와 라우팅 설정을 확인하세요.', 'probe-warning'));
  panel.append(node('p', '현재 표시된 서비스의 TCP 출발지만 비교합니다. VRF와 로컬망은 등록값이며 출발지가 일치해도 실제 VRF를 확정할 수 없습니다.', 'probe-note'));
  return panel;
}

function matrix({sites, services}, {node, point}, expired) {
  const counts = {ok: 0, failed: 0, unknown: 0};
  const table = node('table'), head = table.createTHead().insertRow(), body = table.createTBody();
  table.setAttribute('aria-label', '등록 서비스별 지점 준비 상태와 TCP 검사 결과');
  const first = node('th', '등록 서비스');
  first.scope = 'col';
  first.append(node('small', 'IP · TCP 포트'));
  head.append(first);
  function siteLabel(site) {
    const label = node('span', site.name, 'probe-site');
    if (sites.some(other => other.id !== site.id && other.name === site.name)) {
      label.append(node('small', site.id));
    }
    label.append(node('small', readiness[expired ? 'unknown' : site.state]));
    return label;
  }
  for (const site of sites) {
    const column = node('th');
    column.scope = 'col';
    column.append(siteLabel(site));
    head.append(column);
  }
  for (const {ip, port, observations} of services) {
    const row = body.insertRow(), service = node('th');
    service.scope = 'row';
    const link = point(ip);
    link.dataset.service = `${ip}:${port}`;
    service.append(link, node('small', `TCP ${port}`));
    row.append(service);
    observations.forEach((sample, index) => {
      const cell = row.insertCell(), result = node('span'), site = siteLabel(sites[index]);
      site.setAttribute('aria-hidden', 'true'); // Visible counterpart of the column header on phones.
      const outcome = expired ? 'unknown' : sample.outcome;
      cell.dataset.outcome = outcome;
      counts[outcome]++;
      if (outcome === 'unknown') {
        result.append(node('b', '미확인'), node('small', unknowns[expired ? 'expired' : sample.reason]));
      } else {
        result.append(node('b', outcome === 'ok' ? '연결 성공' : failures[sample.reason]), node('small', `${sample.latency_ms} ms`));
        if (outcome === 'ok' && sample.source_check) {
          result.append(node('small', sources[sample.source_check], sample.source_check === 'mismatch' ? 'probe-warning' : ''));
        }
      }
      cell.append(site, result);
    });
  }
  const totals = node('div', '', 'probe-totals'), known = counts.ok + counts.failed;
  totals.append(node('strong', `결과 있음 ${known} / ${services.length * sites.length}`),
    node('span', `서비스 ${services.length}개 × 지점 ${sites.length}곳`),
    node('b', `연결 성공 ${counts.ok}`, counts.ok ? 'probe-ok' : ''), node('b', `검사 실패 ${counts.failed}`, counts.failed ? 'probe-failed' : ''),
    node('b', `미확인 ${counts.unknown}`));
  return [totals, table, node('p', '지점의 준비 상태와 TCP 검사 결과는 다릅니다. 연결 성공은 서비스 전체의 정상을 보장하지 않으며, ' +
    '검사 실패만으로 단절을 판단할 수 없습니다. 연결 시도 전에 검사 제한시간이 끝날 수도 있습니다.', 'probe-note')];
}

export function mountProbes(root, ctx) {
  const {vrf, ip, api, signal, stamp, node, filter} = ctx;
  root.replaceChildren(document.getElementById('probe-template').content.cloneNode(true));
  const el = key => root.querySelector('#probe-' + key);
  const picker = el('ip'), refresh = el('refresh'), results = el('results'), status = el('status');
  root.querySelector('h2').append(node('small', `VRF · ${vrf}`));
  root.hidden = false;
  let timer, tick;
  function stopClock() {
    clearTimeout(timer);
    tick = null;
    el('ttl').textContent = '';
  }
  signal.addEventListener('abort', stopClock, {once: true});
  document.addEventListener('visibilitychange', () => tick?.(), {signal});
  window.addEventListener('focus', () => tick?.(), {signal});

  function options(services = []) {
    const addresses = ip ? [ip] : [...new Set(services.map(service => service.ip))];
    picker.replaceChildren(new Option('전체 IP', ''), ...addresses.map(value => new Option(value, value)));
    picker.value = ip;
    picker.disabled = !addresses.length;
  }
  picker.addEventListener('change', () => {
    if (picker.value !== ip) filter(picker.value);
  }, {signal});

  function show(data, snapshot) {
    const focus = results.contains(document.activeElement) ? document.activeElement.dataset.service : null;
    root.dataset.snapshot = snapshot;
    status.textContent = snapshots[snapshot];
    const expired = snapshot === 'expired';
    results.replaceChildren(...(data.services.length ? [locations(data, ctx, expired), ...matrix(data, ctx, expired)] : []));
    if (focus) {
      const link = [...results.querySelectorAll('a')].find(item => item.dataset.service === focus);
      if (link) link.focus({preventScroll: true});
      else {
        status.tabIndex = -1;
        status.focus();
      }
    }
  }

  function clear() {
    stopClock();
    options();
    delete root.dataset.snapshot;
    results.replaceChildren();
    el('start').textContent = el('read').textContent = '';
  }

  function read(automatic = false) {
    if (refresh.disabled || signal.aborted) return;
    // Keep the previous expiry clock running during a passive refresh.
    if (!automatic) clear();
    if (document.hidden) {
      status.textContent = '새로고침을 눌러 저장된 결과를 확인하세요.';
      return;
    }
    if (!automatic) status.textContent = '저장된 결과를 불러오고 있습니다.';
    refresh.disabled = true;
    let last = performance.now(), wall = Date.now();
    api('probes', 'probes', ip ? {vrf, ip} : {vrf}, data => {
      validate(data, ctx);
      stopClock();
      options(data.services);
      refresh.disabled = false;
      el('start').textContent = data.collected_at ? '수집 시작 ' + stamp(data.collected_at) : '';
      el('read').textContent = '조회 ' + stamp(data.as_of);
      if (data.snapshot !== 'fresh') return show(data, data.snapshot);

      // Deduct the whole request, including body decoding. Count suspension but never extend on rollback.
      const age = Number(micros(data.as_of) - micros(data.collected_at)) / 1000;
      let left = Math.min(210000 - age, data.remaining_ms);
      tick = () => {
        clearTimeout(timer);
        const now = performance.now(), currentWall = Date.now();
        left -= Math.max(0, now - last, currentWall - wall);
        last = now;
        wall = currentWall;
        if (left <= 0) {
          stopClock();
          show(data, 'expired');
          return;
        }
        el('ttl').textContent = `만료까지 ${Math.ceil(left / 1000)}초`;
        timer = setTimeout(tick, document.hidden ? left : Math.min(1000, left));
      };
      tick();
      if (left > 0) show(data, 'fresh');
    }, () => {
      clear();
      refresh.disabled = false;
      status.textContent = '결과를 확인하지 못했습니다. 조회 권한과 연결 상태를 확인한 뒤 다시 시도하세요.';
    });
  }
  const auto = el('auto');
  let interval;
  function schedule() {
    clearInterval(interval);
    if (!document.hidden && auto.getAttribute('aria-pressed') === 'true') {
      interval = setInterval(() => { if (!document.hidden) read(true); }, 30000);
    }
  }
  auto.addEventListener('click', () => {
    auto.setAttribute('aria-pressed', String(auto.getAttribute('aria-pressed') !== 'true'));
    schedule();
  }, {signal});
  signal.addEventListener('abort', () => clearInterval(interval), {once: true});
  document.addEventListener('visibilitychange', schedule, {signal});
  refresh.addEventListener('click', () => read(), {signal});
  if (ctx.deferRead) {
    options();
    status.textContent = '원장이 변경되었습니다. 새로고침을 눌러 결과를 다시 확인하세요.';
  } else read();
}
