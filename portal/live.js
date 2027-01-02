// The server selects the authentication profile and enforces directory permissions.
import {mountAccess} from './access.js';
import {mountInbox, mountRequests} from './inbox.js';
import {actions, mountChangeReceipt, reservationNote, transitionNote, transitionNotes} from './change_receipt.js';
import {mountOperations} from './operations.js';
import {mountPlanning} from './planning.js';
import {mountDashboard} from './dashboard.js';
import {activity, allocation, coverageCheck, reviewBlock, showPublication} from './inspection.js';
import {renderFollowup} from './followup.js';
import {aggregate, micros, timeKey, utc, validateEvidence} from './metrics.js';

const $ = id => document.getElementById(id);
// A layout preference only: keep the same controls, URL and any unsaved input.
const railToggle = $('rail-toggle');
railToggle.onclick = () => {
  const compact = $('rail').classList.toggle('compact');
  railToggle.setAttribute('aria-expanded', String(!compact));
  railToggle.title = railToggle.ariaLabel = compact ? '메뉴 펼치기' : '메뉴 접기';
};
$('views').addEventListener('click', event => {
  if (event.target.closest('button[aria-pressed]')) window.scrollTo(0, 0);
});
// Scroll only the local strip, including partly visible keyboard destinations.
function revealView(nav, current = nav.querySelector('button[aria-pressed=true]:not([hidden])')) {
  if (nav.scrollWidth <= nav.clientWidth) return;
  if (!current) return;
  const strip = nav.getBoundingClientRect(), item = current.getBoundingClientRect();
  if (item.left < strip.left + 4) nav.scrollLeft += item.left - strip.left - 4;
  else if (item.right > strip.right - 4) nav.scrollLeft += item.right - strip.right + 4;
}
const navSize = new ResizeObserver(entries => {
  for (const {target} of entries) revealView(target, target.querySelector('button:focus') ?? undefined);
});
for (const nav of [$('views'), $('access-views')]) {
  nav.addEventListener('focusin', event => revealView(nav, event.target));
  navSize.observe(nav);
}
const reasons = {
  UNALLOCATED_SEEN: '미할당 관측 · 발생 당시 할당 이력과 출처를 확인하세요.',
  ASSIGNED_QUIET: '할당 후 최근 30일 미관측 · 예외와 실제 사용 여부를 확인하세요. 자동 회수 대상이 아닙니다.',
  COVERAGE_GAP: '수집 공백 · 장애나 범위 누락으로 판정을 보류합니다.',
  PREVIOUS_ALLOCATION: '이전 할당에서 관측 · 반납 이전 기록을 현재 부서의 사용으로 해석하지 마세요.',
  POLICY_SEEN: '예약·제외 주소에서 관측 · 정책과 작업 일정을 확인하세요.',
};
const labels = {
  EXPORT_UPGRADE_REQUIRED: '넓은 대역은 DB 갱신(031)이 필요합니다. 운영자에게 문의하거나 /24~32 대역으로 좁혀 요청하세요.',
  EXPORT_BUSY: '처리 대기 중인 CSV가 많습니다. 내 CSV 작업을 확인한 뒤 잠시 후 다시 요청하세요.',
  EXPORT_EXPIRED: '파일이 만료됐습니다. 현재 범위를 확인한 뒤 다시 요청하세요.',
  EXPORT_STALE: '원장이나 관측 결과가 변경됐습니다. 현재 범위를 확인한 뒤 다시 요청하세요.',
  AUDIT_UNAVAILABLE: '감사 기록을 저장하지 못했습니다. 잠시 후 다시 시도하세요.',
  POOL_IN_USE: '할당·예약·유예·보호 상태 또는 최근 관측을 확인하세요. 빈 대역에 수집 공백만 남았다면 대역 회수에서 수동 확인을 검토하세요.',
  FORCE_NOT_NEEDED: '수동 확인이 필요하지 않습니다. 새로고침 후 일반 반납 또는 대역 회수를 이용하세요.',
  POOL_OWNER: '배정 부서가 다릅니다. 관리 대역 변경은 IP 자원 관리에서 신청하세요.',
  POOL_OVERLAP: '이미 등록된 상위 대역과 겹칩니다.',
  POOL_CONFLICT: '선택한 구간의 상태와 CIDR 경계를 확인하세요. 기존 원장 구간은 변경할 수 없습니다.',
  POOL_LIMIT: '구간 한도에 도달했습니다. 미배정 형제 구간을 먼저 병합하세요.',
  401: '사용자를 확인할 수 없습니다. 활성 사용자를 다시 선택하세요.', 403: '이 기능을 사용할 권한이 없습니다.',
  404: '조회할 수 없는 대상입니다.', 409: '정보가 변경됐거나 충돌했습니다. 새로고침 후 다시 확인하세요.',
  422: '입력한 값과 범위를 확인하세요.', 429: '요청이 많습니다. 잠시 후 다시 시도하세요.',
  503: '서비스를 사용할 수 없습니다. 잠시 후 다시 시도하세요.',
  HISTORY_INCOMPLETE: '이력 불완전 · 해당 시점의 상태를 확인할 수 없습니다.',
  FOLLOWUP_NOT_READY: '전환 시작 기록이 없습니다. 전환 후 새로고침하세요.',
  ROLLUP_NOT_READY: '집계가 아직 준비되지 않았습니다. 운영자에게 집계 발행 여부를 확인한 뒤 새로고침하세요.',
  POLICY_STALE: '다른 변경이 먼저 저장됐습니다. 최신 권한을 다시 불러오세요.',
  POLICY_LIMIT: '정책의 등록 한도에 도달했습니다.',
  GROUP_IN_USE: '하위 그룹·소속 사용자·직접 권한이 남았습니다. 연결을 먼저 해제하거나 그룹 정리 후 삭제를 선택하세요.',
  PROTECTED_GROUP: '보호된 관리자 계정과 그룹은 변경하거나 삭제할 수 없습니다.',
  DEPARTMENT_IN_USE: '사용 중인 부서입니다. 부서 지정 권한·하위 부서·대역 배정·사용 또는 예약 IP·미결 신청을 먼저 확인하세요.',
  RETIRED_ID: '삭제 이력이 있는 사용자 ID, 부서 코드 또는 VRF ID입니다. 기존 기록 보호를 위해 다른 값을 사용하세요.',
  VRF_IN_USE: '사용 중인 VRF는 삭제할 수 없습니다. 등록된 Probe, 권한 규칙, 대역, IP, 위임, 관측 범위, 반출 작업과 미결 신청을 확인하세요.',
  ALREADY_EXISTS: '동일한 ID 또는 권한이 이미 등록되어 있습니다.',
  NO_CHANGE: '기존 설정과 같습니다. 변경할 항목을 확인하세요.',
  REQUESTER_REVOKED: '신청자의 현재 권한으로는 적용할 수 없습니다. 새로 신청하세요.',
  CLOCK_SKEW: 'DB 시각이 이전 기록보다 이릅니다. 운영자에게 시각 동기화를 요청하세요.',
  APPROVAL_EXPIRED: '승인 기한이 지났습니다. 적용하려면 새로 신청하세요.',
  RELEASE_GRACE: '반납 유예 중입니다. 주소 상세의 재검증 가능 시각을 확인하세요.',
  HOLD_MISMATCH: '원래 반납 기록과 현재 상태가 다릅니다. 주소와 위임 이력을 확인하세요.',
  ORIGINAL_EXPIRED: '기존 할당·예약 기간이 끝나 복원할 수 없습니다.',
  DEPENDENCY_BLOCKED: '의존 자산 또는 보호 정책이 남아 있어 처리를 보류합니다.',
  RECENT_EVIDENCE: '최근 30일 내 관측 기록이 있어 변경을 보류합니다.',
  COVERAGE_GAP: '수집 공백이 있어 변경을 보류합니다. 유효하지 않은 필수 관측 자료가 있으면 먼저 수집 오류를 해소하세요.',
  NOT_FREE: '사용 중이거나 예약·유예 중인 주소입니다.',
};
const noFilter = {department_code: '', allocation: '', activity: ''};
const mapView = {view: '', basis: '', range: ''};
const handoverRange = {vrf: 'lab', cidr: '10.10.10.128/28', ip: ''};
const initial = {vrf: 'core', cidr: '10.10.10.0/24', ip: '10.10.10.2', mode: 'allocation', as_of: '', group_by: '', ...noFilter, ...mapView};
const state = {...initial};
let session, actor = 'manager', rows = [];
const pilotMode = document.body.dataset.pilot === 'core';
const rehearsal = document.body.dataset.rehearsal === 'lab';
const accountMode = document.body.dataset.accounts === 'true';
const demoMode = !accountMode && !pilotMode && !rehearsal;
const practiceMode = demoMode && document.body.dataset.practice === 'true';
const quickPractice = practiceMode && document.body.dataset.quickApply === 'true';
const smallSiteMode = demoMode && document.body.dataset.smallSite === 'true';
const reviewMap = accountMode || practiceMode || smallSiteMode;
if (smallSiteMode) {
  Object.assign(initial, {vrf: 'branch', cidr: '10.34.32.0/24', ip: '10.34.32.1'});
  Object.assign(state, initial);
  actor = 'maker';
  document.querySelector('.demo').textContent = '소규모 실습 · 합성 데이터';
  $('actor').replaceChildren(new Option('신청자 (maker)', 'maker'), new Option('승인자 (checker)', 'checker'),
    ...Array.from({length: 7}, (_, i) => new Option(`조회자 ${i + 1} (reader${i + 1})`, `reader${i + 1}`)),
    new Option('권한 관리자 (access)', 'access'));
}
let pilot, identity;
const credentials = () => accountMode ? identity.headers() :
  pilotMode ? pilot.headers() : {Authorization: 'Bearer demo-' + actor};
let unmountAccess, reconnectAfterPublish = null;
let unmountOperations, refreshingExports, jobs = {};
let unmountPlanning, unmountDashboard, unmountPools, unmountProbes;
let requestCenter;
const channels = new Map();
const kstOffset = 9 * 3600 * 1000;
const localTime = iso => new Date(Date.parse(iso) + kstOffset).toISOString().slice(0, 19);
const stamp = iso => iso ? localTime(iso).replace('T', ' ') + ' KST' : '기록 없음';
// Keep the DB's fractional precision for approval and lifecycle boundaries.
const exactStamp = iso => new Date(Date.parse(iso) + kstOffset).toISOString().split('.')[0].replace('T', ' ') +
  iso.slice(19, -1) + ' KST';
const integer = n => Number.isSafeInteger(n) && n >= 0;
const validTime = value => typeof value === 'string' && value.endsWith('Z') && Number.isFinite(Date.parse(value));
const prefix = cidr => cidr.slice(0, cidr.lastIndexOf('.') + 1);
const octet = ip => Number(ip.split('.').at(-1));
const validIP = ip => typeof ip === 'string' && ip.split('.').length === 4 &&
  ip.split('.').every(part => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) < 256);
const flagged = row => row.allocation === 'FREE' && row.activity === 'SEEN';
const incomplete = row => accountMode && !row.covered;
const allowed = action => Boolean(session?.actions.includes(action));
const canViewRequests = () => !pilotMode && !rehearsal && (allowed('request') || allowed('approve'));
const canViewProbes = vrf => accountMode && session?.probes === true && allowed('read') && session.vrfs.includes(vrf);
const singleOperator = () => accountMode && session?.single_operator === true && session.subject === 'access';
const managesProbes = vrf => accountMode && Array.isArray(session?.probe_vrfs) && session.probe_vrfs.includes(vrf) &&
  session.vrfs.includes(vrf) && (singleOperator() || session.grants.some(g => g.vrf === vrf &&
    g.cidr === session.vrf_scopes[vrf] && g.department_code === null && g.actions.includes('manage_probes')));
const isoTime = local => new Date(local + '+09:00').toJSON()?.replace('.000Z', 'Z') ?? '';
const invalidTime = '연도 네 자리와 시·분·초를 확인하세요.';
const day = 86400000;
const present = obj => Object.fromEntries(Object.entries(obj).filter(([, value]) => value !== ''));

function network(value) {
  if (typeof value !== 'string') return null;
  const [ip, size, ...rest] = value.split('/');
  if (rest.length || !validIP(ip) || !/^(?:[0-9]|[12]\d|3[0-2])$/.test(size)) return null;
  if (numericIP(ip) % (2 ** (32 - Number(size)))) return null;
  return {ip, bits: Number(size)};
}

function inside(ip, cidr) {
  const net = network(cidr);
  return net && net.bits >= 24 && ip.startsWith(prefix(cidr)) && octet(ip) >= octet(net.ip) &&
    octet(ip) < octet(net.ip) + 2 ** (32 - net.bits);
}

const rights = {read: '조회 · 통계', history: '이력', request: '신청', approve: '승인', audit: '감사', export: '내보내기',
  manage_probes: 'Probe 관리'};
const numericIP = ip => ip.split('.').reduce((n, part) => n * 256 + Number(part), 0);
function intersects(left, right) {
  const a = network(left), b = network(right);
  if (!a || !b) return false;
  const size = 2 ** (32 - Math.min(a.bits, b.bits));
  return Math.floor(numericIP(a.ip) / size) === Math.floor(numericIP(b.ip) / size);
}

// Intersection is sufficient for masked reads, not for registration or grants.
function contains(scope, cidr) {
  return network(scope)?.bits <= network(cidr)?.bits && intersects(scope, cidr);
}

function mapBlock(vrf, ip) {
  const scope = session.vrf_scopes[vrf];
  return inside(ip, scope) ? scope : prefix(ip) + '0/24';
}

const defaultGroup = cidr => network(cidr).bits < 16 ? 'department' : 'block';
const region = cidr => cidr.split('.').slice(0, 2).join('.') + '.0.0/16';

// Dashboard and planning detail are /16 windows. Keep one option per grant
// plus the active selection, even for a /0; never enumerate every window.
function reportWindows(vrf) {
  const grants = (session.grants || []).filter(g => g.vrf === vrf && g.actions.includes('read'));
  const ranges = new Set(grants.map(g => region(g.cidr)));
  const wide = grants.some(g => network(g.cidr).bits < 16);
  const visible = cidr => network(cidr)?.bits === 16 && grants.some(g => intersects(g.cidr, cidr));
  if (wide) {
    if (visible(state.range)) ranges.add(state.range);
    if (network(state.cidr) && visible(region(state.cidr))) ranges.add(region(state.cidr));
  }
  return {ranges, wide, visible};
}

function validScopes({vrfs, vrf_scopes: scopes, grants, pool_vrfs: pools = []}) {
  if (!Array.isArray(vrfs) || vrfs.length > 128 || new Set(vrfs).size !== vrfs.length ||
      !scopes || typeof scopes !== 'object' || Array.isArray(scopes) || Object.keys(scopes).length !== vrfs.length ||
      !vrfs.every(v => typeof v === 'string' && v && Object.hasOwn(scopes, v) && network(scopes[v])) ||
      !Array.isArray(pools) || !pools.every(v => vrfs.includes(v))) return false;
  if (grants === undefined) return !accountMode && !pools.length;
  return Array.isArray(grants) && grants.every(g => g && vrfs.includes(g.vrf) && contains(scopes[g.vrf], g.cidr) &&
    Array.isArray(g.actions) && g.actions.includes('read')) && vrfs.every(v => grants.some(g => g.vrf === v));
}

function permits(action, row) {
  if (!session?.grants) return allowed(action);
  return session.grants.some(g => g.vrf === state.vrf && g.actions.includes(action) &&
    intersects(g.cidr, row ? `${row.ip}/32` : state.cidr) &&
    (!row || g.department_code === null || g.department_code === row.department_code));
}

function poolGrant(vrf, action) {
  return session?.pool_vrfs?.includes(vrf) && allowed(action) && session.grants.some(g =>
    g.vrf === vrf && g.cidr === session.vrf_scopes[vrf] && g.department_code === null && g.actions.includes(action));
}
const canViewPools = vrf => poolGrant(vrf, 'request') || poolGrant(vrf, 'approve');

// The current owner and an override can require different grants. Boundary
// addresses belong to the authorized map but have no editor action.
function inRequestScope(row) {
  if (row?.pool_managed && !row.managing_department_code) return false;
  return row && !state.as_of && permits('request', row) &&
    permits('request', {ip: row.ip, department_code: row.managing_department_code});
}

function canRequest(row) {
  if (row?.pool_managed && row.allocation === 'BLOCKED' && !row.release_hold) return false;
  if (rehearsal && (!session?.write_enabled || row?.allocation !== 'FREE' ||
      row.activity !== 'QUIET' || row.future_reserved)) return false;
  return inRequestScope(row);
}

// Never disable the whole editor when a delegation or return may need review.
function assignmentHold(row) {
  if (row.pool_managed !== true || row.allocation !== 'FREE') return '';
  return [...usageHolds(row).values()].join(' ');
}

// Keep positive evidence even during an outage. Missing per-IP review data
// is not a negative finding; the ordinary demo has no review contract.
function usageHolds(row) {
  const issues = new Map();
  if (row.activity === 'SEEN') issues.set('최근 관측', '최근 30일 내 관측 기록이 있습니다. 실제 사용 여부를 확인하세요.');
  if (!row.covered || row.activity === 'UNKNOWN') {
    issues.set('수집 불완전', coverageHold(row.coverage_reason));
  }
  if (row.future_reserved) issues.set('향후 예약', '향후 예약이 있습니다. 예약 일정을 확인하세요.');
  if (!reviewMap) return issues;
  if (!row.flags) issues.set('보호·예정 미확인', '보호 정보 미확인. 예정 구간도 확인할 수 없습니다. 권한과 조회 범위를 확인하세요.');
  if (row.flags?.protected) issues.set('보호·의존성', '보호 정책이나 의존 자산이 남아 있습니다.');
  if (row.flags?.scheduled && !row.future_reserved) issues.set('예정 구간', '예정 구간이 있습니다. 일정을 확인하세요.');
  return issues;
}

function coverageHold(code) {
  if (code === 'NO_SCOPE' && singleOperator()) return '필수 관측 범위가 없습니다. 권한 문제가 아닙니다. ' +
    '관측 범위를 등록하고 최근 30일 수집 이력을 반입한 뒤 새로고침하세요.';
  if (code === 'NO_SCOPE') return '필수 관측 범위가 없습니다. 운영자에게 범위 등록을 요청하세요.';
  if (code === 'STALE') return '관측 자료가 오래됐습니다. 최근 수집 시각을 확인하세요.';
  if (code === 'INVALID') return '관측 자료가 유효하지 않습니다. 수집 오류를 확인하세요.';
  const {label, advice} = coverageCheck(code);
  return '관측 자료가 불완전합니다. ' + (label ? `${label}: ${advice}` : '수집 공백을 확인하세요.');
}

function initialBlock(vrf, current) {
  const scope = session.vrf_scopes[vrf];
  const rules = session.grants?.filter(g => g.vrf === vrf && g.actions.includes('read'));
  if (!rules?.length) return contains(scope, current) ? current : scope;
  if (contains(scope, current) && rules.some(g => intersects(g.cidr, current))) return current;
  const net = network(rules[0].cidr);
  return net.bits < 24 ? rules[0].cidr : mapBlock(vrf, net.ip);
}

// Without an address selection, even a narrow account grant can contain
// the demo block by coincidence. Start from the grant instead.
function initialView(vrf, view) {
  const useGrant = accountMode || network(session.vrf_scopes[vrf]).bits < 16;
  return {...initial, vrf, view, cidr: useGrant ? initialBlock(vrf, '') : initial.cidr, ip: ''};
}

// Changing VRFs may change both the visible address and the kind of read:
// /0–23 is a rollup, never an address-map query.
function mapSelection(vrf, current, ip = '', group = '') {
  const cidr = initialBlock(vrf, current);
  return {vrf, cidr, ip: inside(ip, cidr) ? ip : '', group_by: network(cidr).bits < 24 ? group || defaultGroup(cidr) : ''};
}

function scopeError() {
  $('search-error').textContent = `${session.vrf_scopes[state.vrf]} 안에서 IPv4 또는 경계에 맞는 CIDR을 입력하세요.`;
}

function myAccess() {
  const el = $('my-access');
  el.hidden = !session?.grants;
  if (el.hidden) return;
  const groups = singleOperator() ? '1인 운영' : session.groups.map(g => g.name).join(', ') || '소속 없음';
  if (singleOperator()) $('access-scope-help').textContent =
    '1인 운영에서만 적용되는 관리 범위입니다. 그룹 권한은 바뀌지 않습니다. 대역을 누르면 해당 VRF로 이동합니다.';
  $('access-summary').textContent = `내 권한 · ${session.name} (${session.subject})  /  ${groups}  /  VRF ${session.vrfs.length}개`;
  const filter = $('permission-filter').value;
  const list = $('access-rules');
  list.replaceChildren();
  for (const g of session.grants) {
    const actions = singleOperator() && managesProbes(g.vrf) ? [...g.actions, 'manage_probes'] : g.actions;
    if (filter && !actions.includes(filter)) continue;
    const source = session.groups.some(group => group.id === g.group_id) ? '소속' : '상속';
    const card = node('article'), jump = node('button', `${g.vrf} · ${g.cidr}`);
    jump.onclick = () => {
      el.open = false;
      navigate({...initial, vrf: g.vrf, cidr: g.cidr, ip: '', department_code: g.department_code ?? '',
        group_by: network(g.cidr).bits < 24 ? defaultGroup(g.cidr) : ''});
    };
    const labels = Object.keys(rights).filter(k => actions.includes(k)).map(k => {
      if (k === 'manage_probes' && !managesProbes(g.vrf)) return 'Probe 관리 (관리망 전체 규칙 필요)';
      return singleOperator() && k === 'request' ? '직접 적용' : rights[k];
    });
    card.append(node('b', singleOperator() ? '서버 설정 · 1인 운영' : `${source} · ${g.group_name} (${g.group_id})`), jump,
      node('p', `${g.department_code ?? '모든 부서'}  /  ${labels.join(' · ')}`));
    list.append(card);
  }
  if (!list.childElementCount) list.append(node('p', '해당하는 권한이 없습니다.'));
}
$('permission-filter').onchange = myAccess;

function save(push = false) {
  const {vrf, view, basis, range, ip} = state;
  const values = view === 'probes' ? {vrf, view, ip} : view ? {vrf, view, basis, range} : state;
  const query = '?' + new URLSearchParams(present(values));
  if (pilotMode) return pilot.save(query, push, session);
  if (query !== location.search) history[push ? 'pushState' : 'replaceState'](null, '', query);
}

function restore({deferMap = false, resetReport = false, probeRejected = false} = {}) {
  if (!allowed('read') || !session.vrfs.length) return;
  $('search-error').textContent = '';
  const params = new URLSearchParams(pilotMode ? pilot.restore(session) : location.search);
  Object.assign(state, initial);
  for (const key of Object.keys(initial)) {
    if (params.has(key)) state[key] = params.get(key);
  }
  // A setup link is only a draft. Never substitute another visible VRF or
  // the entire management network when the requested network is invalid or out of scope.
  const requested = params.getAll('vrf');
  const registration = accountMode ? params.get('register') : null;
  if (state.view === 'pools' || registration !== null) {
    const eligible = state.view === 'pools' && requested.length === 1 && canViewPools(state.vrf);
    const draft = params.size === 3 && poolGrant(state.vrf, 'request') &&
      contains(session.vrf_scopes[state.vrf], registration);
    if (!eligible || (registration !== null && !draft)) {
      Object.assign(state, initialView(session.vrfs[0], 'invalid'));
      return load();
    }
    Object.assign(state, initialView(state.vrf, 'pools'));
    // Keep the original scope through reloads until a request is accepted.
    if (!registration) save();
    return load({registration});
  }
  // A default VRF can seed the controls, but no view may inherit another VRF's target.
  if (!session.vrfs.includes(state.vrf)) state.vrf = session.vrfs.includes('core') ? 'core' : session.vrfs[0];
  if (requested.length > 1 || (requested.length === 1 && requested[0] !== state.vrf)) {
    Object.assign(state, initial, {vrf: state.vrf, cidr: '', ip: ''});
    return load({invalidVrf: true});
  }
  if (state.view === 'probe-settings') {
    const {vrf} = state;
    if (!managesProbes(vrf) || requested.length !== 1 || params.size !== 2) {
      Object.assign(state, initial, {vrf, cidr: '', ip: ''});
      load();
      $('search-error').textContent = 'Probe 관리 링크의 VRF와 담당 권한을 확인하세요.';
      return;
    }
    Object.assign(state, initialView(vrf, 'probe-settings'));
    return load({probeRejected});
  }
  if (state.view === 'requests') {
    if (!canViewRequests() || requested.length !== 1 || params.size !== 2) {
      Object.assign(state, initial, {vrf: state.vrf, cidr: '', ip: ''});
      load();
      $('search-error').textContent = '신청·승인 링크의 VRF와 권한을 확인하세요.';
      return;
    }
    Object.assign(state, initialView(state.vrf, 'requests'));
    return load();
  }
  if (state.view === 'probes') {
    // Never widen a malformed point link to the entire VRF, or inherit the demo IP.
    const {vrf} = state, ip = params.get('ip');
    if (!canViewProbes(vrf) || requested.length !== 1 || params.size !== (ip === null ? 2 : 3) ||
        (ip !== null && !validIP(ip))) {
      Object.assign(state, initial, {vrf, cidr: '', ip: ''});
      load();
      $('search-error').textContent = '조회할 수 없는 링크입니다. VRF, IP와 조회 권한을 확인하세요.';
      return;
    }
    Object.assign(state, initialView(vrf, 'probes'), {ip: ip ?? ''});
    save();
    return load();
  }
  if (state.view === 'followup') {
    const permitted = session.followup === true && state.vrf === 'lab';
    Object.assign(state, initial, permitted ? {...handoverRange, view: 'followup'} :
      mapSelection(state.vrf, initial.cidr));
    save();
    return load();
  }
  // Policy changes retire reports. Return to the map only after validating its VRF.
  if (!resetReport && (state.view === 'plan' || (!pilotMode && state.view === 'dashboard'))) {
    const {vrf, view, basis, range} = state;
    Object.assign(state, initialView(vrf, view), {basis, range});
    return load();
  }
  if (network(session.vrf_scopes[state.vrf]).bits < 16 && !params.has('cidr') && !params.has('ip')) {
    state.cidr = initialBlock(state.vrf, '');
    state.ip = '';
  }
  Object.assign(state, mapView);
  if (state.mode !== 'activity') state.mode = 'allocation';
  // A bookmarked installation network selects the same first visible row as a direct click.
  if (accountMode && params.has('cidr') && !params.has('ip')) state.ip = '';
  if (!params.has('cidr')) state.cidr = params.has('ip') ? mapBlock(state.vrf, state.ip) : initialBlock(state.vrf, state.cidr);
  if (!contains(session.vrf_scopes[state.vrf], state.cidr) ||
      (params.has('ip') && (!validIP(state.ip) || !inside(state.ip, state.cidr)))) {
    Object.assign(state, initial, {vrf: state.vrf, cidr: '', ip: ''});
    return load();
  }
  if (!permits('history')) state.as_of = '';
  if (!validIP(state.ip) || !inside(state.ip, state.cidr)) state.ip = '';
  if ((state.as_of && !validTime(state.as_of)) ||
      (state.activity && !Object.hasOwn(activity, state.activity)) ||
      (state.allocation && !Object.hasOwn(allocation, state.allocation)) || state.department_code.length > 40) {
    Object.assign(state, initial, mapSelection(state.vrf, initial.cidr, initial.ip));
    $('search-error').textContent = '지원하지 않는 URL입니다. 기본 대역을 표시합니다.';
  }
  if (network(state.cidr).bits < 24) {
    if (![...$('group-by').options].some(o => o.value === state.group_by)) state.group_by = defaultGroup(state.cidr);
    Object.assign(state, {ip: '', as_of: '', allocation: '', activity: ''});
  } else state.group_by = '';
  if (deferMap) {
    state.ip = '';
    showControls();
    $('message').textContent = '조회할 대역이나 IP를 입력하세요.';
    return;
  }
  load();
}

// The native time filter edits whole seconds; history links can select a finer instant.
let timeEdited = false;
$('as-of-input').oninput = () => { timeEdited = true; };

function showControls() {
  $('vrf').value = state.vrf;
  const plan = state.view === 'plan', followup = state.view === 'followup', dashboard = state.view === 'dashboard';
  $('vrf').disabled = followup;
  $('show-pools').hidden = !canViewPools(state.vrf);
  if (practiceMode && actor === 'manager') $('practice-pools').hidden = $('show-pools').hidden || state.view === 'pools';
  $('show-pools').setAttribute('aria-pressed', String(state.view === 'pools'));
  $('show-requests').hidden = !canViewRequests();
  $('show-requests').setAttribute('aria-pressed', String(state.view === 'requests'));
  $('show-dashboard').setAttribute('aria-pressed', String(dashboard));
  $('show-probes').hidden = !canViewProbes(state.vrf);
  $('show-probe-settings').hidden = !managesProbes(state.vrf);
  $('show-probe-settings').setAttribute('aria-pressed', String(state.view === 'probe-settings'));
  $('show-probes').setAttribute('aria-pressed', String(state.view === 'probes'));
  $('dash-scope').hidden = !dashboard;
  $('show-plan').setAttribute('aria-pressed', String(plan));
  $('show-followup').setAttribute('aria-pressed', String(followup));
  $('show-map').setAttribute('aria-pressed', String(!state.view));
  revealView($('views'));
  document.querySelector('h1').textContent = dashboard ? 'IP 할당 대시보드' : followup ? '전환 후 점검' : plan ? '부서별 자원 계획' : '주소 탐색';
  if (state.view === 'pools') document.querySelector('h1').textContent = 'IP 자원 관리';
  if (state.view === 'requests') document.querySelector('h1').textContent = $('show-requests').title;
  if (state.view === 'probes') document.querySelector('h1').textContent = '지점 감시';
  if (state.view === 'probe-settings') document.querySelector('h1').textContent = 'Probe 관리';
  document.title = document.querySelector('h1').textContent + ' · IPAtlas';
  $('plan-scope').hidden = $('plan-basis').hidden = $('plan-time').hidden = !plan;
  const pickRegion = (plan || dashboard) && reportWindows(state.vrf).wide;
  $('find').hidden = Boolean(state.view) && !pickRegion;
  $('query').placeholder = pickRegion ? '조회할 IP 또는 /16' : 'IP, 끝자리 또는 CIDR';
  $('query').setAttribute('aria-label', $('query').placeholder);
  if (state.view) {
    $('up').hidden = $('filters').hidden = true;
    $('find').reset();
    $('filters').reset();
    return;
  }
  $('query').value = state.cidr;
  $('department').value = state.department_code;
  $('allocation').value = state.allocation;
  $('activity').value = state.activity;
  $('time-filter').hidden = !permits('history') || Boolean(state.group_by);
  $('activity').parentElement.hidden = $('allocation').parentElement.hidden = Boolean(state.group_by);
  const bits = network(session.vrf_scopes[state.vrf])?.bits;
  $('up').hidden = Boolean(state.group_by) || bits >= 24;
  $('up').textContent = `${state.as_of ? '현재 ' : ''}/${bits} 통계`;
  $('as-of-input').value = state.as_of ? localTime(state.as_of) : '';
  timeEdited = false;
  $('now').hidden = !state.as_of;
  $('filters').hidden = false;
  for (const field of ['allocation', 'activity']) {
    $('by-' + field).setAttribute('aria-pressed', String(state.mode === field));
  }
}

function navigate(values, options) {
  $('search-error').textContent = '';
  Object.assign(state, values);
  save(true);
  load(options);
}

// Both directions are bookmarkable. A normal click stays in this authenticated document.
function probeLink(label, target) {
  const link = node('a', label);
  link.href = '?' + new URLSearchParams(target);
  link.onclick = event => {
    if (!link.isConnected || !canViewProbes(target.vrf) || state.vrf !== target.vrf) return event.preventDefault();
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    const focusPoint = !target.view && Boolean(target.ip);
    navigate({...initialView(target.vrf, target.view || ''), ...target}, {focusPoint});
    if (!focusPoint) {
      $('main').focus({preventScroll: true});
      window.scrollTo(0, 0);
    }
  };
  return link;
}

function node(tag, text = '', style = '') {
  const element = document.createElement(tag);
  element.textContent = text;
  if (style) element.className = style;
  return element;
}

function requireData(ok) {
  if (!ok) throw new Error('Invalid response');
}

function cancel(channel) {
  channels.get(channel)?.abort();
  channels.delete(channel);
}

function sameGrants(previous, current) {
  return Array.isArray(current.grants) && validScopes(current) &&
    previous.vrfs.every(v => previous.vrf_scopes[v] === current.vrf_scopes[v]) &&
    ['subject', 'actions', 'vrfs', 'write_enabled', 'groups', 'grants', 'followup', 'probes', 'probe_vrfs', 'pool_vrfs', 'single_operator'].every(key =>
      JSON.stringify(previous[key]) === JSON.stringify(current[key]));
}

// A directory edit may affect a different team. Keep the open form only when
// the server confirms the same identity, capabilities and exact grant sources.
async function samePermissions(owner, rev, previous, lateReceipt) {
  try {
    const reply = await fetch('/api/v2/session', {headers: credentials(),
      signal: owner.signal, cache: 'no-store', redirect: 'error'});
    if (identity?.refused(reply.status)) return false;
    if (!reply.ok) return false;
    const current = await reply.json();
    const fresh = lateReceipt ? integer(current.revision) && current.revision >= previous.revision :
      String(current.revision) === rev;
    return fresh && sameGrants(previous, current) ? current : false;
  } catch {
    return false;
  }
}

// Retire superseded reads, including replies whose body has not settled yet.
async function api(channel, path, params, done, onError, payload, key, previewHash) {
  cancel(channel);
  const owner = new AbortController();
  channels.set(channel, owner);
  const timeout = setTimeout(() => owner.abort(), 20000);
  let error = '응답을 확인하지 못했습니다. 연결 상태를 확인하고 다시 시도하세요.';
  let code, status;
  try {
    const headers = credentials();
    if ((channel === 'publish' || (payload && (key || path === 'probe-settings'))) && session?.revision) {
      headers['X-Access-Revision'] = String(session.revision);
    }
    if (key) headers['Idempotency-Key'] = key;
    const options = {headers, signal: owner.signal, cache: 'no-store', redirect: 'error'};
    if (payload) {
      headers['Content-Type'] = 'application/json';
      if (previewHash) headers['X-Preview-Hash'] = previewHash;
      options.method = 'POST';
      options.body = JSON.stringify(payload);
    }
    const url = '/api/v2/' + path + (params ? '?' + new URLSearchParams(params) : '');
    const timing = channel === 'change' || channel === 'publish' ?
      {startedAt: performance.now(), wallStart: Date.now()} : null;
    const response = await fetch(url, options);
    const receivedAt = performance.now();
    const body = await response.json();
    if (channels.get(channel) !== owner) return;
    if (identity?.refused(response.status, body.code)) return;
    const rev = response.headers.get('X-Access-Revision');
    if (pilotMode && response.status === 401) {
      pilot.end('세션이 만료되었거나 접근이 중단됐습니다. 다시 연결하세요.');
      return;
    }
    if (session && channel !== 'access' && (response.status === 401 || (rev && rev !== String(session.revision)))) {
      const previous = session;
      // A department can be registered in a different tab while a pool draft is open.
      const poolRead = state.view === 'pools' && path === 'pools' && !payload && response.ok;
      // A concurrent history or recommendation read can advance the same
      // session before this response arrives or during its permission check.
      const revision = Number(rev);
      const stalePoolRead = () => poolRead && session === previous && revision < previous.revision;
      // A successful receipt can predate a newer directory read. Reconfirm the
      // active revision and exact grants instead of losing the accepted ID.
      const lateReceipt = practiceMode && channel === 'publish' && response.ok &&
        integer(revision) && revision > 0 && revision < previous.revision;
      const confirmed = !stalePoolRead() && response.status !== 401 && ($('change').open || (poolRead && !publishing)) &&
        await samePermissions(owner, rev, previous, lateReceipt);
      if (channels.get(channel) !== owner) return;
      if (stalePoolRead()) {
        // An older directory can still disprove the mounted ledger's scope or policy.
        return onError('이전 응답입니다. 다시 조회하세요.', 'STALE_POOL_READ', response.status, body);
      }
      if (!confirmed || session !== previous) {
        if (publishing) reconnectAfterPublish = response.status;
        else reconnect(response.status, channel, channel === 'probe-settings' && Boolean(payload) &&
          response.status === 409 && body.code === 'POLICY_STALE');
        return;
      }
      // A late permission check must not roll back a newer revision or name.
      if (confirmed.revision > session.revision) {
        session.revision = confirmed.revision;
        // A draft can survive unrelated edits, but export receipts and
        // continuations are bound to the exact directory revision.
        jobs = {};
        if (unmountOperations) showOperations();
        if (session.name !== confirmed.name) {
          session.name = confirmed.name;
          myAccess();
        }
        // Only a fresh list can replace a prior inbox snapshot. An unrelated
        // read can also advance the directory while a detail is on screen.
        if (channel !== 'requests') requestCenter?.invalidate();
        if (inboxActive && !publishing && path !== 'changes') {
          clearDiff();
          $('change-id').value = '';
          changeError('권한 정책이 변경됐습니다. 목록을 다시 조회하세요.');
          if (channel === 'change') return;
        }
      }
    }
    if (!response.ok) {
      status = response.status;
      code = body.code;
      const message = path === 'history' && code === 'RANGE_TOO_DENSE' ?
        '이력 경계가 500개를 초과합니다. 조회 기간을 줄여 다시 확인하세요.' :
        code === 'RANGE_TOO_DENSE' && (path === 'rollups' || path === 'addresses') ?
        '조회 결과가 많습니다. 더 작은 CIDR을 입력하세요.' :
        Object.hasOwn(labels, code) ? labels[code] : labels[status] || error;
      error = message + ` (${code} · 요청 ${body.request_id})`;
      throw new Error('API error');
    }
    requireData(validTime(body.as_of));
    if (path === 'addresses' && params?.as_of) {
      requireData(utc(params.as_of) && utc(body.as_of) && timeKey(params.as_of) === timeKey(body.as_of));
      requireData(Array.isArray(body.items));
      const tick = micros(body.as_of);
      for (const item of body.items) validateEvidence(item, tick);
    }
    if (path === 'rollups' || path === 'dashboard') done(body, receivedAt);
    else if (channel === 'ops-export') done(body, response.headers.get('X-Export-Remaining-Ms'));
    else if (timing) done(body, {...timing, remaining: response.headers.get('X-Approval-Remaining-Ms')});
    else done(body);
  } catch {
    if (channels.get(channel) === owner) onError(error, code, status);
  } finally {
    clearTimeout(timeout);
    if (channels.get(channel) === owner) channels.delete(channel);
  }
}

function exportFailure(code, status) {
  return Object.assign(new Error('CSV 다운로드 실패'), {code, status});
}

// Fetch decodes the body. Content-Length, if present, describes the encoded
// transfer; enforce our cap on bytes actually read, including chunked bodies.
async function exportBytes(response, limit) {
  const encoding = response.headers.get('Content-Encoding')?.toLowerCase();
  const raw = response.headers.get('Content-Length');
  const fixed = raw !== null && (!encoding || encoding === 'identity');
  if (!response.body || response.status !== 200 ||
      response.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase() !== 'text/csv') {
    throw exportFailure('EXPORT_FORMAT');
  }
  if (fixed && (!/^[1-9]\d*$/.test(raw) || Number(raw) > limit)) throw exportFailure('EXPORT_SIZE');
  const reader = response.body.getReader();
  let bytes = new Uint8Array(fixed ? Number(raw) : Math.min(limit, 65536)), used = 0;
  try {
    while (true) {
      const {done, value} = await reader.read();
      if (done) break;
      const next = used + value.byteLength;
      if (next > limit || (fixed && next > bytes.length)) throw exportFailure('EXPORT_SIZE');
      if (next > bytes.length) {
        const larger = new Uint8Array(Math.min(limit, Math.max(next, bytes.length * 2)));
        larger.set(bytes);
        bytes = larger;
      }
      bytes.set(value, used);
      used = next;
    }
  } finally {
    reader.releaseLock();
  }
  if (!used || (fixed && used !== bytes.length)) throw exportFailure('EXPORT_SIZE');
  return bytes.subarray(0, used);
}

async function download(jobId, signal) {
  const current = jobs.current, owner = session;
  requireData(!pilotMode && !signal.aborted && current?.job_id === jobId && uuid.test(jobId));
  // A recovered job belongs to its original range, not the active map.
  const range = network(current.scope.cidr);
  requireData(range?.bits >= 16);
  if (!crypto.subtle) throw exportFailure('EXPORT_CONTEXT');
  const headers = {...credentials(), 'Content-Type': 'application/json', 'X-Access-Revision': String(owner.revision)};
  const transfer = new AbortController();
  const response = await fetch(`/api/v2/exports/${jobId}/download`, {method: 'POST', body: '{}', headers,
    cache: 'no-store', redirect: 'error', signal: AbortSignal.any([signal, transfer.signal, AbortSignal.timeout(20000)])});
  let bytes;
  try {
    const code = response.ok ? null : (await response.json().catch(() => null))?.code;
    requireData(!signal.aborted && session === owner && jobs.current === current);
    if (!response.ok && identity?.refused(response.status, code)) throw exportFailure('SESSION_CHANGED');
    const rev = response.headers.get('X-Access-Revision');
    if (response.status === 401 || (rev && rev !== String(owner.revision))) {
      reconnect(response.status);
      throw exportFailure('SESSION_CHANGED');
    }
    if (!response.ok) throw exportFailure(code, response.status);
    if (rev !== String(owner.revision)) throw exportFailure('EXPORT_REVISION');
    bytes = await exportBytes(response, range.bits >= 24 ? 65536 : 16 * 1024 * 1024);
  } finally {
    // Stop reading on an early refusal (bad headers, oversize or stale view).
    transfer.abort();
  }
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  requireData(!signal.aborted && session === owner && jobs.current === current);
  if (Array.from(digest, n => n.toString(16).padStart(2, '0')).join('') !== current.sha256) {
    throw exportFailure('EXPORT_DIGEST');
  }
  return new Blob([bytes], {type: 'text/csv'});
}

function clearOperations() {
  unmountOperations?.();
  unmountOperations = null;
  for (const channel of ['ops-export', 'ops-export-list', 'ops-audit', 'ops-export-audit']) cancel(channel);
}

function showOperations() {
  clearOperations();
  unmountOperations = mountOperations($('operations'), {session, state: {...state}, api, download, stamp, jobs, practiceMode});
}

function validateRow(row, vrf) {
  if (row.release_hold !== undefined) requireData(row.allocation === 'BLOCKED' &&
    uuid.test(row.release_hold.release_id) && validTime(row.release_hold.eligible_at));
  requireData(row.vrf === vrf && validIP(row.ip) && intersects(session.vrf_scopes[vrf], `${row.ip}/32`) &&
    integer(row.address_version) && integer(row.policy_version) &&
    typeof row.allocation === 'string' && Object.hasOwn(allocation, row.allocation) &&
    typeof row.activity === 'string' && Object.hasOwn(activity, row.activity) &&
    [row.covered, row.seen_during_assignment, row.future_reserved].every(v => typeof v === 'boolean') &&
    [row.valid_from, row.valid_to, row.last_seen].every(v => v === null || validTime(v)) &&
    (row.reason === null || Object.hasOwn(reasons, row.reason)));
}

function facts(entries) {
  const list = node('dl');
  for (const [name, value] of entries) list.append(node('dt', name), node('dd', value));
  return list;
}

const department = (name, code) => !code ? '미지정' : name ? `${name} · ${code}` : code;
// Evaluate only the selected, authorized address, using its own ledger snapshot.
function releaseReview(row) {
  if (row.allocation === 'FREE') return null;
  const canForce = accountMode && session.write_enabled && poolGrant(row.vrf, 'request');
  if (row.pool_managed !== true && !canForce) return null;
  const issues = usageHolds(row);
  const manual = canForce &&
    row.covered === false && row.activity === 'UNKNOWN' && issues.size === 1 && issues.has('수집 불완전') &&
    ['NO_SCOPE', 'COVERAGE_GAP', 'STALE', 'OUTAGE', 'DELAYED', 'SAMPLED'].includes(row.coverage_reason) &&
    (['ASSIGNED', 'RESERVED'].includes(row.allocation) || (row.allocation === 'BLOCKED' && row.release_hold));
  if (row.pool_managed !== true && !manual) return null;
  const early = Boolean(row.release_hold && timeKey(row.mapAt) < timeKey(row.release_hold.eligible_at));
  if (manual && !early) {
    const next = row.release_hold ? `재검증 가능 시각: ${exactStamp(row.release_hold.eligible_at)}. 확정 후에도 새 할당은 관측 요건을 충족해야 합니다.` :
      '사용 등록·예약만 종료하고 최소 24시간 동안 재사용을 차단합니다.';
    return {manual: true, title: row.release_hold ? '강제 반납 확정 검토' : '강제 반납 검토',
      note: `${coverageCheck(row.coverage_reason).label} · 미사용이 확인된 것은 아닙니다. 담당자에게 직접 확인한 경우에만 진행하세요. ${next}`};
  }
  const blocked = [...issues.values()].join(' ');
  if (!row.release_hold) {
    return {blocked, title: blocked ? '반납 보류' : '반납 검토',
      note: blocked || `사용 종료와 자산·DNS·보안 의존성을 확인하세요. ${singleOperator() ? '반납' : '승인'} 후 최소 24시간은 재사용할 수 없습니다. 이후 별도 반납 확정이 필요합니다.`};
  }
  const eligible = row.release_hold.eligible_at;
  const when = exactStamp(eligible);
  if (manual && early) return {early, blocked, title: '반납 유예 중',
    note: `재사용할 수 없습니다. ${when} 이후 새로고침한 뒤 미사용을 다시 확인하고 반납 확정을 검토하세요.`};
  if (blocked) return {early, blocked, title: '반납 확정·보상 보류',
    note: early ? `${blocked} 보류 사유를 해소한 뒤 바로 새로고침하세요. 잘못 반납했다면 유예 중에도 보상 변경을 검토할 수 있습니다. 반납 확정은 ${when} 이후 새로고침해 검토하세요.` :
      `${blocked} 확정 재검증 시각: ${when}. 보류 사유를 해소한 뒤 새로고침하세요.`};
  return {early, title: early ? '반납 유예 중' : '반납 확정 검토',
    note: early ? `${when} 이후 새로고침해 확정을 검토하세요. 자동 해제되지 않습니다. 잘못 반납했다면 보상 변경을 선택하세요.` :
      `재검증 시각: ${when}. 반납 확정 전에는 재사용할 수 없습니다.`};
}

function showRelease(target, info) {
  target.className = info.early || info.blocked || info.manual ? 'release-step wait' : 'release-step';
  target.replaceChildren(node('strong', info.title), node('p', info.note));
}

function coverageFacts(row) {
  if (row.covered) return [['수집 범위', '충족']];
  if (!accountMode) return [['수집 범위', '불완전' + (row.coverage_reason ? ' · ' + row.coverage_reason : '')]];
  const {code, advice} = coverageCheck(row.coverage_reason);
  return [['수집 범위', code ? `불완전 · ${code}` : '불완전'], ['수집 점검', advice]];
}

function operatorScope(vrf) {
  if (!accountMode || location.protocol !== 'https:' || vrf !== state.vrf ||
      typeof vrf !== 'string' || !/^[a-z][a-z0-9_-]{0,31}$/.test(vrf)) return null;
  return session?.vrf_scopes[vrf];
}

function appendVerificationHandoff(target, {vrf, cidr, generation}) {
  if (!contains(operatorScope(vrf), cidr) ||
      !(network(cidr)?.bits >= 24) || !integer(generation) || generation < 1) return;
  const label = '운영자에게 전달할 대조 조건', panel = node('details', '', 'coverage-handoff');
  panel.id = 'verify-handoff';
  const args = `--vrf ${vrf} --cidr ${cidr} --expect-generation ${generation}`;
  panel.append(node('summary', label), node('p', 'verify-rollup · 발행 세대 고정'),
    node('small', '이 범위의 조회가 승인된 운영자에게만 전달하세요. IP 목록은 복사하거나 전송하지 않습니다.'),
    ...handoffControls(panel, label, '대조 조건 복사', args));
  panel.ontoggle = () => { if (!panel.open) panel.querySelector('[role=status]').replaceChildren(); };
  target.append(panel);
}

function appendCoverageHandoff(target, vrf, mapAt, {ip, cidr, ips}) {
  // The HTTP account demo and non-account profiles have no corresponding operator database.
  const scope = operatorScope(vrf);
  if (!scope || !utc(mapAt) || mapAt.slice(0, 10) < '0001-01-31') return;
  const block = cidr !== undefined;
  if (block) {
    if (network(cidr)?.bits !== 24 || !contains(scope, cidr)) return;
  } else if (!(ips ?? [ip]).every(value => validIP(value) && intersects(scope, `${value}/32`))) return;
  const label = block ? '운영자에게 전달할 대역 조회 조건' : ips ? '운영자에게 전달할 IP 조회 조건' : '운영자에게 전달할 조회 조건';
  const panel = node('details', '', 'coverage-handoff');
  panel.id = ips ? 'plan-coverage-handoff' : 'coverage-handoff';
  panel.append(node('summary', label), node('p', `${block || ips ? '현재 원장' : '지도'} 기준 · ${exactStamp(mapAt)}`),
    node('small', block ? '대역 전체 조회가 승인된 운영자에게만 전달하세요. 자동으로 전송되지 않습니다.' :
      'VRF, IP, 기준 시각만 담습니다. 복사해도 자동으로 전송되지 않습니다.'));
  const controls = address => handoffControls(panel, label, block ? '대역 조회 조건 복사' : '조회 조건 복사',
    `--vrf ${vrf} ${block ? '--cidr ' + cidr : '--ip ' + address} --as-of ${mapAt}`);
  if (ips) {
    const prompt = node('label', '점검할 IP'), picker = node('select'), selection = node('div');
    picker.autocomplete = 'off';
    picker.append(new Option('목록에서 IP 선택', ''), ...ips.map(value => new Option(value, value)));
    picker.onchange = () => {
      if (!picker.isConnected) return;
      selection.replaceChildren(...(ips.includes(picker.value) ? controls(picker.value) : []));
    };
    prompt.append(picker);
    panel.append(prompt, selection);
  } else panel.append(...controls(ip));
  panel.ontoggle = () => { if (!panel.open) panel.querySelector('[role=status]')?.replaceChildren(); };
  target.append(panel);
}

// Clipboard writes cannot be cancelled. Serialize all diagnostic copies across views.
let copyingHandoff = false;
function handoffControls(panel, label, buttonLabel, args) {
  const field = node('textarea', '', 'mono');
  field.readOnly = true;
  field.spellcheck = false;
  field.autocomplete = 'off';
  field.rows = 5;
  field.setAttribute('aria-label', label);
  field.value = args;
  const copy = node('button', buttonLabel), status = node('small');
  copy.type = 'button';
  status.setAttribute('role', 'status');
  // Changing the IP retires the controls even while the same disclosure remains open.
  const active = () => copy.isConnected && panel.open;
  copy.onclick = async event => {
    if (!event.isTrusted || !active() || copy.hasAttribute('aria-disabled')) return;
    if (copyingHandoff) {
      status.textContent = '앞선 복사가 끝나지 않아 복사하지 않았습니다. 잠시 후 다시 시도하세요.';
      return;
    }
    copyingHandoff = true;
    copy.setAttribute('aria-disabled', 'true');
    status.textContent = '복사 중…';
    try {
      await navigator.clipboard.writeText(args);
      if (active()) status.textContent = '조회 조건을 복사했습니다.';
    } catch {
      if (!active()) return;
      status.textContent = '위의 조회 조건을 직접 복사하세요.';
      if (document.activeElement === copy) field.select();
    } finally {
      copyingHandoff = false;
      copy.removeAttribute('aria-disabled');
    }
  };
  return [field, copy, status];
}

function evidence(row, hold = '', release = null) {
  const display = value => accountMode && utc(value) ? exactStamp(value) : stamp(value);
  const tags = node('div', '', 'tags');
  tags.append(node('span', allocation[row.allocation], row.allocation), node('span', activity[row.activity], row.activity));
  const parts = [tags];
  if (release) {
    const panel = node('div');
    panel.id = 'release-review';
    showRelease(panel, release);
    parts.push(panel);
  } else if (row.pool_managed && !hold) parts.push(node('p', '부서 배정 대역 · 개별 IP는 관리 부서에만 할당할 수 있습니다.', 'notice'));
  if (row.release_hold && !release) parts.push(node('p', `반납 유예 · ${display(row.release_hold.eligible_at)}부터 재검증 가능. ` +
    '반납 확정 전에는 재사용할 수 없습니다.', 'notice'));
  if (row.reason && !((hold || release) && row.reason === 'COVERAGE_GAP')) parts.push(node('p', reasons[row.reason], 'notice'));
  parts.push(node('h4', '담당 및 할당'), facts([
    ['담당 부서', department(row.department, row.department_code)],
    ['관리 부서', row.matched_prefix && !row.managing_department_code ? '비공개' :
      department(row.managing_department_name, row.managing_department_code)],
    ['사용 부서', department(row.using_department_name, row.using_department_code)],
    ['지정 기준', row.origin === 'override' ? '개별 지정' : row.origin === 'prefix' ? '대역 상속' : '미지정'],
    ['적용 대역', row.matched_prefix ?? '없음'], ['용도', row.purpose ?? '미등록'],
    ['유효 시작', display(row.valid_from)], ['유효 종료', row.valid_to ? display(row.valid_to) : '—'],
    ['향후 예약', row.future_reserved ? '있음' : '없음'],
  ]), node('h4', '관측 근거 · 최근 30일'), facts([
    ['마지막 관측', display(row.last_seen)], ['출처', row.source ?? '기록 없음'],
    ...coverageFacts(row),
    ['현재 할당 중 관측', row.allocation !== 'ASSIGNED' ? '해당 없음' : row.seen_during_assignment ? '있음' : '없음'],
  ]));
  return parts;
}

function clearTimeline() {
  cancel('history');
  $('timeline').replaceChildren();
}

function clearHistory() {
  clearTimeline();
  $('history').hidden = true;
}

const narrow = matchMedia('(max-width: 759px)');
const sector = index => Math.floor(index % 16 / 4);
const cells = () => $('map').querySelectorAll('button');
function showSector(value) {
  $('columns').hidden = !narrow.matches;
  $('slice').value = String(value);
  cells().forEach((button, index) => {
    button.parentElement.hidden = narrow.matches && sector(index) !== value;
  });
}
narrow.onchange = () => showSector(state.ip ? sector(octet(state.ip)) : 0);
$('slice').onchange = () => {
  const value = Number($('slice').value);
  const first = rows.find(row => sector(octet(row.ip)) === value);
  if (first) select(first.ip);
  else showSector(value);
};

function usageCard(row, permitted, hold, release) {
  const card = $('usage-card'), request = $('request');
  card.replaceChildren();
  card.hidden = !permitted || row.pool_managed !== true;
  request.textContent = '변경 미리보기';
  request.classList.remove('primary');
  if (card.hidden) return;
  const {allocation: kind} = row;
  const held = release && !release.early ? '반납 확정 대기' : '반납 유예 중';
  const name = {ASSIGNED: '사용 등록됨', RESERVED: '예약 중', BLOCKED: row.release_hold ? held : '할당 제외',
    FREE: hold ? '사용 등록 보류' : '미할당'}[kind];
  card.append(node('strong', name));
  if (kind === 'ASSIGNED' || kind === 'RESERVED') {
    if (kind === 'ASSIGNED') card.append(node('p', `사용 부서 · ${department(row.using_department_name, row.using_department_code)}`));
    card.append(node('p', `용도 · ${row.purpose || '미등록'}`));
  } else if (hold) {
    const notice = node('p', `예약·할당 보류: ${hold}`);
    notice.id = 'assignment-hold';
    card.append(notice);
  } else if (kind === 'FREE') {
    card.append(node('p', '미할당은 실제 미사용을 보장하지 않습니다. ' +
      (singleOperator() ? '용도를 입력해 직접 할당하세요.' : '용도를 입력해 할당을 신청하세요.') +
      ' 기간을 정하려면 작업에서 예약을 선택하세요.'));
  }
  request.textContent = kind === 'FREE' ? '이 IP 사용 등록' : row.release_hold ? '반납 확정·취소 검토' : '반납 검토';
  if (!session.write_enabled) request.textContent += ' · 미리보기만';
  request.classList.toggle('primary', kind === 'FREE' && !hold);
}

function select(ip, focus = false, push = true) {
  clearHistory();
  const row = rows.find(r => r.ip === ip);
  state.ip = row?.ip || '';
  save(push);
  showSector(row ? sector(octet(row.ip)) : 0);
  for (const button of $('map').querySelectorAll('button:enabled')) {
    const chosen = button.dataset.ip === state.ip;
    button.tabIndex = chosen ? 0 : -1;
    button.setAttribute('aria-pressed', String(chosen));
    if (chosen && focus) button.focus();
  }
  $('ip').textContent = state.ip || '선택한 주소 없음';
  $('vrf-name').textContent = 'VRF · ' + state.vrf;
  const permitted = canRequest(row);
  const hold = permitted && assignmentHold(row);
  const release = permitted && releaseReview(row);
  usageCard(row, permitted, hold, release);
  if (release?.manual) $('request').textContent = release.title;
  const picker = $('usage-picker');
  if (picker && row) {
    const ips = Array.from(picker.options, option => option.value);
    if (ips.includes(row.ip)) picker.value = row.ip;
    $('usage-next').textContent = `다음 후보 IP · ${nextIP(ips)} →`;
  }
  $('evidence').replaceChildren(...(row ? evidence(row, hold, release) : []));
  if (row?.allocation === 'ASSIGNED' && !state.as_of && canViewProbes(row.vrf)) {
    const link = probeLink('이 IP의 지점 감시 →', {vrf: row.vrf, view: 'probes', ip: row.ip});
    link.id = 'probe-ip-link';
    $('evidence').querySelector('.tags').append(link);
  }
  if (row?.timelinePoint) {
    $('evidence').prepend(node('p', `변경 시점 · ${exactStamp(row.mapAt)} 기준으로 다시 조회한 원장입니다.`, 'point-caption'));
  }
  if (row && incomplete(row)) appendCoverageHandoff($('evidence'), row.vrf, row.mapAt, {ip: row.ip});
  $('to-detail').hidden = $('back').hidden = !row;
  $('to-detail').textContent = `${state.ip} · 상세 보기 ↓`;
  $('history').hidden = !row || !permits('history', row);
  $('request').hidden = !permitted;
  $('request').disabled = Boolean(hold);
  if (hold) $('request').setAttribute('aria-describedby', 'assignment-hold');
  else if (release) $('request').setAttribute('aria-describedby', 'release-review');
  else $('request').removeAttribute('aria-describedby');
  if (!pilotMode && (allowed('audit') || (allowed('export') && !unmountOperations))) {
    showOperations();
  }
}

function summary(field, names) {
  const group = node('div', '', 'legend'), bar = node('div', '', 'map-bar');
  bar.setAttribute('role', 'img');
  for (const [code, label] of Object.entries(names)) {
    const item = node('span'), count = rows.filter(row => row[field] === code).length;
    item.append(node('i', '', code), label, node('b', count));
    group.append(item);
    if (count) {
      const segment = node('i', '', code);
      segment.style.flexGrow = count;
      bar.append(segment);
    }
  }
  bar.setAttribute('aria-label', [...group.children].map(item => item.textContent).join(', '));
  group.prepend(bar);
  return group;
}

function openPoolView() {
  if ($('show-pools').hidden) {
    $('search-error').textContent = '현재 VRF의 대역 관리 권한을 확인하세요.';
    return;
  }
  $('show-pools').focus();
  $('show-pools').click();
}

function usageGroups(managed) {
  const candidates = [], reasons = new Map(), occupied = new Map();
  let free = 0, noScope = 0;
  function add(groups, key, row) {
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(row);
  }
  for (const row of managed) {
    if (row.allocation !== 'FREE') {
      const status = row.release_hold ? '반납 유예' : row.allocation === 'RESERVED' ? '예약 중' : allocation[row.allocation];
      add(occupied, status, row);
      continue;
    }
    free++;
    const issues = usageHolds(row);
    if (!issues.size) candidates.push(row);
    for (const reason of issues.keys()) add(reasons, reason, row);
    if (!row.covered) {
      const {label} = coverageCheck(row.coverage_reason);
      if (label) add(reasons, label, row);
      if (row.coverage_reason === 'NO_SCOPE') noScope++;
    }
  }
  return {candidates, free, noScope, reasons, occupied};
}

function usageJump(label, matches) {
  const button = node('button', label);
  button.setAttribute('aria-controls', 'map details');
  button.onclick = () => { if (button.isConnected) selectNext(matches); };
  return button;
}

function usagePicker() {
  if (state.as_of || !permits('request') || pilotMode || rehearsal) return [];
  const managed = rows.filter(row => row.pool_managed === true && inRequestScope(row));
  if (!managed.length && !poolGrant(state.vrf, 'request')) return [];
  const group = node('div', '', 'usage-picker');
  group.tabIndex = -1;
  group.setAttribute('role', 'group');
  group.setAttribute('aria-label', 'IP 사용 등록');
  if (!managed.length) {
    const pools = node('button', 'IP 자원 관리로 이동');
    pools.onclick = () => { if (pools.isConnected) openPoolView(); };
    group.append(node('strong', '조회 결과에 사용 등록 대상 관리 IP가 없습니다.'), pools,
      node('small', '미배정 구간은 먼저 부서에 배정하세요. 이미 배정했다면 조회 범위와 필터를 확인하세요.'));
    return [group];
  }
  // Only FREE rows split into candidates and holds. Tags may overlap.
  const {candidates, free, noScope, reasons, occupied} = usageGroups(managed);
  group.append(node('strong', session.write_enabled ? 'IP 사용 등록' : 'IP 사용 등록 · 미리보기만'),
    node('span', `조회한 관리 IP ${managed.length}개 중 미할당 ${free}개`),
    node('b', `검토 후보 ${candidates.length}개`), node('b', `보류 ${free - candidates.length}개`, 'usage-count'));
  if (candidates.length) {
    const controls = node('div', '', 'usage-controls');
    const label = node('label', '검토 후보'), picker = node('select');
    picker.id = 'usage-picker';
    picker.autocomplete = 'off';
    for (const row of candidates) picker.add(new Option(row.ip, row.ip));
    const go = node('button', 'IP 선택');
    go.setAttribute('aria-controls', 'details');
    go.onclick = () => {
      if (!go.isConnected) return;
      const row = candidates.find(item => item.ip === picker.value);
      if (!row || !rows.includes(row) || !canRequest(row)) return;
      select(row.ip);
      $('request').focus({preventScroll: true});
      $('details').scrollIntoView({block: 'start'});
    };
    label.append(picker);
    const next = usageJump('다음 후보 IP', candidates);
    next.id = 'usage-next';
    controls.append(label, go, next);
    group.append(controls, node('small', singleOperator() ? 'IP를 선택해 용도를 입력한 뒤 미리보기에서 직접 적용하세요.' :
      canQuickApply() ? 'IP와 용도를 확인한 뒤 검증용 즉시 적용 또는 승인 요청을 선택하세요.' :
      'IP를 선택해 용도를 입력하세요. 다른 담당자가 승인해야 사용이 확정됩니다.'));
  } else {
    const advice = free && noScope === free ?
      (singleOperator() ? coverageHold('NO_SCOPE') : '필수 관측 범위가 없습니다. 운영자에게 범위 등록과 수집 이력 확인을 요청하세요.') :
      free ? '보류 사유를 눌러 해당 IP의 근거를 확인하세요.' : '미할당 IP가 있는 다른 구간이나 필터를 확인하세요.';
    group.append(node('small', `현재 조회 결과에 등록 후보가 없습니다. ${advice}`));
  }
  if (!reviewMap) group.append(node('small', '일반 데모 · 보호·예정 미확인. 미리보기에서 다시 확인하세요.'));
  for (const [title, groups, style] of [['보류 사유 (IP별 중복 가능)', reasons, 'usage-reasons'],
                                        ['그 밖의 관리 IP', occupied, 'usage-states']]) {
    if (!groups.size) continue;
    const tags = node('div', '', style);
    tags.append(node('span', title));
    for (const [name, matches] of groups) tags.append(usageJump(`${name} ${matches.length}개 →`, matches));
    group.append(tags);
  }
  return [group];
}

function mapActions() {
  const group = node('div', '', 'scope-actions');
  const quiet = rows.filter(r => r.allocation === 'ASSIGNED' && r.activity === 'QUIET').length;
  const review = node('button', `할당 중 미관측 ${quiet}개` + (quiet ? '만 보기' : ''));
  review.id = 'scope-review';
  review.disabled = !quiet;
  if (state.allocation === 'ASSIGNED' && state.activity === 'QUIET') {
    review.disabled = false;
    review.textContent = '할당·관측 필터 해제';
    review.onclick = () => navigate({allocation: '', activity: ''});
  } else review.onclick = () => navigate({allocation: 'ASSIGNED', activity: 'QUIET'});
  const plan = node('button', '현재 VRF 부서별 계획 →');
  plan.id = 'scope-plan';
  plan.onclick = () => { $('show-plan').focus(); $('show-plan').click(); };
  group.append(node('small', '조회 결과 · 최근 30일'), review);
  const gaps = rows.filter(incomplete);
  if (gaps.length) {
    const seen = gaps.filter(row => row.activity === 'SEEN').length;
    const jump = node('button', `수집 불완전 ${gaps.length}개` + (seen ? ` · 관측 ${seen}개 포함` : '') + ' · 다음 IP →');
    jump.id = 'coverage-next';
    jump.onclick = () => { if (jump.isConnected) selectNext(gaps); };
    group.append(jump);
  }
  group.append(plan);
  return group;
}

function render(data, query, timelinePoint) {
  const flags = reviewBlock({validateRow, inside}, data, query);
  const items = new Map();
  for (const row of data.items) {
    requireData(!query.department_code || query.department_code === (row.department_code ?? '-'));
    if (query.review && row.release_hold) requireData(utc(data.as_of) && utc(row.release_hold.eligible_at));
    items.set(row.ip, {...row, mapAt: data.as_of, flags: flags.get(row.ip), timelinePoint});
  }
  const grid = node('table');
  grid.setAttribute('aria-label', state.cidr + ' · IP 끝자리');
  let line;
  rows = [];
  for (let i = 0; i < 256; i++) {
    if (i % 16 === 0) line = grid.insertRow();
    const ip = prefix(state.cidr) + i, row = items.get(ip);
    const button = node('button', i, row ? row[state.mode] : 'empty');
    button.disabled = !row;
    button.dataset.ip = ip;
    button.title = row ? [ip, allocation[row.allocation], activity[row.activity], row.department ?? '미지정'].join(' · ')
      : ip + ' · 조회 결과 없음';
    if (row) {
      rows.push(row);
      if (flagged(row)) button.dataset.flag = 'true';
      if (incomplete(row)) {
        button.dataset.gap = 'true';
        button.title += ' · 수집 불완전';
      }
    }
    button.setAttribute('aria-label', button.title);
    line.insertCell().append(button);
  }
  $('map').replaceChildren(grid);
  $('scope').textContent = state.cidr;
  $('scope-count').textContent = `조회된 주소 ${rows.length}개`;
  $('as-of').textContent = (query.as_of ? '과거 조회 · ' + exactStamp(data.as_of) : stamp(data.as_of)) + ' 기준';
  $('from').value = localTime(new Date(Date.parse(data.as_of) - 30 * day).toISOString());
  $('to').value = localTime(data.as_of);
  const count = rows.filter(flagged).length;
  $('next').hidden = !count;
  $('next').textContent = `미할당 관측 ${count}개 · 다음 위치 →`;
  const codes = new Map(rows.filter(row => row.department_code).map(row => [row.department_code, row.department]));
  $('codes').replaceChildren(new Option('미지정', '-'), ...Array.from(codes, ([code, name]) => new Option(name || code, code)));
  $('summary').replaceChildren(...usagePicker(), summary('allocation', allocation), summary('activity', activity), mapActions());
  $('workspace').hidden = false;
  $('message').textContent = rows.length ? '' : '조회 결과가 없습니다. 대역이나 필터를 확인하세요.';
  select(items.has(state.ip) ? state.ip : rows[0]?.ip, false, false);
}

function clearMap() {
  requestCenter?.destroy();
  requestCenter = null;
  unmountProbes?.();
  unmountProbes = null;
  unmountPools?.();
  unmountPools = null;
  unmountDashboard?.();
  unmountDashboard = null;
  cancel('followup');
  $('followup').hidden = true;
  $('followup').replaceChildren();
  unmountPlanning?.();
  unmountPlanning = null;
  clearOperations();
  clearHistory();
  cancel('stats');
  stopStatsClock?.();
  stopStatsClock = null;
  $('stats').hidden = $('rollups').hidden = true;
  $('rollups').tBodies[0].replaceChildren();
  $('rollups').tFoot.replaceChildren();
  $('generation').replaceChildren();
  $('stats-title').replaceChildren();
  rows = [];
  $('workspace').hidden = true;
  $('usage-card').hidden = true;
  $('usage-card').replaceChildren();
  $('request').hidden = true;
  for (const id of ['map', 'summary', 'ip', 'evidence', 'as-of', 'scope-count', 'vrf-name', 'scope', 'codes', 'next', 'to-detail']) $(id).replaceChildren();
}

function load({registration = null, appliedPool = null, appliedIp = null, keepReceipt = false, recheck = null, probeRejected = false,
               timelinePoint = false, focusPoint = false, focusUsage = false, invalidVrf = false} = {}) {
  if ($('change').open && !publishing && !keepReceipt) dismissChange();
  cancel('find');
  cancel('map');
  clearMap();
  showControls();
  if (state.view === 'invalid') {
    clearBlocks();
    $('message').textContent = '상위 대역 등록 링크의 VRF, CIDR 및 신청 권한을 확인하세요. 메뉴에서 다시 시작할 수 있습니다.';
    return;
  }
  if (state.view === 'requests') {
    clearBlocks();
    $('message').textContent = '';
    if (!canViewRequests()) return;
    requestCenter = mountRequests($('requests'), {
      session, vrf: state.vrf, api, cancel, node, stamp, actions, uuid, validIP, requireData,
      openMap() {
        $('show-map').click();
        $('query').focus();
      },
      select(row, vrf) {
        if (publishing || $('change').open) return;
        openChange(false);
        $('change-id').value = row.change_id;
        lookupChange(row, vrf);
      },
    });
    return;
  }
  if (state.view === 'probe-settings') {
    clearBlocks();
    const {vrf} = state, owner = session, root = $('probe-settings');
    if (!managesProbes(vrf)) return;
    const lifetime = new AbortController(), {signal} = lifetime;
    unmountProbes = () => {
      lifetime.abort();
      cancel('probe-settings');
      cancel('probe-scopes');
      root.hidden = true;
      root.replaceChildren();
      $('refresh').parentElement.hidden = false;
    };
    $('message').textContent = 'Probe 설정을 불러오고 있습니다.';
    import('./probe_settings.js').then(({mountProbeSettings}) => {
      if (signal.aborted || session !== owner || !managesProbes(vrf)) return;
      mountProbeSettings(root, {vrf, session, signal, api, node, stamp, requireData, validIP, contains, network,
        rejected: probeRejected, cancelScopes: () => cancel('probe-scopes'),
        monitor: () => {
          if (!signal.aborted && canViewProbes(vrf)) navigate(initialView(vrf, 'probes'));
        }});
      $('refresh').parentElement.hidden = true;
      $('message').textContent = '';
    }).catch(() => {
      if (signal.aborted) return;
      unmountProbes();
      $('message').textContent = 'Probe 관리 화면을 열지 못했습니다. 페이지를 다시 열어 주세요.';
    });
    return;
  }
  if (state.view === 'probes') {
    clearBlocks();
    const {vrf, ip} = state, owner = session, root = $('probes');
    if (!canViewProbes(vrf)) return;
    // An approval reload invalidates the old ledger, but is not a request for another snapshot.
    const deferRead = publishing;
    const lifetime = new AbortController(), {signal} = lifetime;
    unmountProbes = () => {
      lifetime.abort();
      cancel('probes');
      root.hidden = true;
      delete root.dataset.snapshot;
      root.replaceChildren();
      $('refresh').parentElement.hidden = false;
    };
    $('message').textContent = '지점 감시 화면을 불러오고 있습니다.';
    import('./probes.js').then(({mountProbes}) => {
      if (signal.aborted || session !== owner || !canViewProbes(vrf)) return;
      mountProbes(root, {vrf, ip, signal, deferRead, api, node, stamp, requireData, validIP,
        inScope: address => owner.grants.some(g => g.vrf === vrf && intersects(g.cidr, `${address}/32`)),
        canInspect: cidr => contains(owner.vrf_scopes[vrf], cidr) && owner.grants.some(g =>
          g.vrf === vrf && g.department_code === null && g.actions.includes('read') && contains(g.cidr, cidr)),
        localLink: cidr => probeLink(cidr, {vrf, cidr, group_by: network(cidr).bits < 24 ? defaultGroup(cidr) : ''}),
        filter: value => navigate({ip: value}),
        point: ip => probeLink(ip, {vrf, cidr: `${ip}/32`, ip})});
      $('refresh').parentElement.hidden = true;
      $('message').textContent = '';
    }).catch(() => {
      if (signal.aborted) return;
      unmountProbes();
      $('message').textContent = '지점 감시 화면을 불러오지 못했습니다. 페이지를 다시 열어 주세요.';
    });
    return;
  }
  if (state.view === 'pools') {
    clearBlocks();
    const owner = session, vrf = state.vrf;
    let retired = false;
    unmountPools = function retire() {
      if (retired) return;
      retired = true;
      if (poolDraftOwner === retire) dismissChange();
      for (const channel of ['pools', 'pool-fit', 'pool-log']) cancel(channel);
      $('pools').hidden = true;
      $('pools').replaceChildren();
    };
    $('message').textContent = '대역 원장을 불러오고 있습니다.';
    import('./pools.js').then(({mountPools}) => {
      if (retired || owner !== session) return;
      mountPools({vrf, session, registration, appliedPool, api, cancel, stamp, timeKey, node, network, intersects, numericIP, requireData,
        actions, previewPool, reviewPool, retire: unmountPools, canRequest: poolGrant(vrf, 'request'),
        canHandoff: canHandoff(), quickApply: canQuickApply(), changeNotes, accountMode,
        openMap: (cidr, focusUsage) => navigate({...initial, vrf, cidr, ip: ''}, {focusUsage})});
    }).catch(() => {
      if (!retired) $('message').textContent = 'IP 자원 관리 화면을 불러오지 못했습니다. 새로고침하세요.';
    });
    return;
  }
  if (state.view === 'dashboard') {
    clearBlocks();
    const openMap = (cidr, allocation = '', activity = '', ip = '', as_of = '') => {
      if (network(cidr)?.bits === 24 && intersects(session.vrf_scopes[state.vrf], cidr) &&
          !contains(session.vrf_scopes[state.vrf], cidr)) cidr = session.vrf_scopes[state.vrf];
      navigate({...initial, vrf: state.vrf, cidr, allocation, activity, ip, as_of});
      $('query').focus();
    };
    unmountDashboard = mountDashboard({state, session, reportWindows, region, api, cancel, navigate, save, stamp, node, inside, validateRow,
      network, intersects, numericIP, exactStamp, timeKey, validateHistory, rehearsal, appendVerificationHandoff,
      appendCoverageHandoff, openMap, inspect: ip => openMap(`${ip}/32`, '', '', ip),
      openTimelinePoint: (ip, as_of) => navigate({...initial, vrf: state.vrf, ip, cidr: `${ip}/32`, as_of},
        {timelinePoint: true}),
      refreshComparison: target => load({recheck: target})}, recheck);
    return;
  }
  if (state.view === 'followup') {
    clearBlocks();
    const root = $('followup');
    $('message').textContent = '전환 시점과 현재 원장을 대조하고 있습니다.';
    return api('followup', 'followup', null, data => {
      requireData(data.profile === (rehearsal ? 'rehearsal' : 'synthetic-history'));
      const inspect = as_of => {
        if (session?.followup !== true || state.view !== 'followup') return;
        navigate({...initial, ...handoverRange, as_of});
        $('query').focus();
      };
      renderFollowup(root, data, {node, stamp, inspect});
      root.hidden = false;
      $('message').textContent = '';
    }, error => {
      root.hidden = true;
      root.replaceChildren();
      $('message').textContent = `전환 후 점검을 표시하지 못했습니다. ${error}`;
    });
  }
  if (state.view === 'plan') {
    clearBlocks();
    unmountPlanning = mountPlanning({state, session, reportWindows, api, cancel, navigate, save, stamp, node, inside, validateRow,
      appendCoverageHandoff,
      inspect: ip => {
        navigate({...initial, vrf: state.vrf, cidr: `${ip}/32`, ip});
        $('query').focus();
      }});
    return;
  }
  if (!contains(session.vrf_scopes[state.vrf], state.cidr)) {
    clearBlocks();
    $('filters').hidden = $('up').hidden = true;
    $('message').textContent = '';
    if (!invalidVrf) return scopeError();
    $('search-error').textContent = '링크의 VRF를 조회할 수 없습니다. VRF를 확인하고 IP 또는 CIDR을 다시 입력하세요.';
    return;
  }
  syncBlocks();
  if (state.group_by) return loadStats();
  $('message').textContent = '주소를 불러오고 있습니다.';
  const {vrf, cidr, ip, department_code, allocation, activity, as_of} = state;
  const query = present({vrf, cidr, department_code, allocation, activity, as_of, limit: 500});
  if (reviewMap && !as_of && permits('request')) query.review = 'true';
  if (timelinePoint || focusPoint || focusUsage) {
    $('message').tabIndex = -1;
    $('message').focus();
  }
  // The point endpoint distinguishes a history gap from an empty /32 map.
  api('map', 'addresses', timelinePoint ? {vrf, ip, as_of} : query, data => {
    if (timelinePoint) requireData(data.items.length === 1 && data.items[0].ip === ip);
    if (appliedIp && !data.items.some(row => row.ip === appliedIp)) {
      clearBlocks();
      $('message').textContent = singleOperator() ? '변경한 IP를 조회할 수 없습니다. 현재 관리망을 확인하세요.' :
        '승인한 IP를 조회할 수 없습니다. 신청자의 현재 조회 권한을 확인하세요.';
      return;
    }
    render(data, query, timelinePoint);
    if ((timelinePoint || focusPoint || focusUsage) && document.activeElement === $('message')) {
      const target = focusUsage ? $('usage-picker') || $('summary').querySelector('.usage-picker') || $('query') : $('details');
      target.focus({preventScroll: true});
      target.scrollIntoView({block: focusUsage ? 'center' : 'start'});
    }
  }, error => {
    clearBlocks();
    clearMap();
    $('message').textContent = error;
  });
}

// The warning belongs to this signed-in document, not to a search or a
// single refresh. Never retain the draft, request ID or body in the banner.
const publishNotice = $('publish-notice');
$('ack-publish').onclick = () => {
  publishNotice.hidden = true;
  $('main').focus();
};

function clearSession(preserveNotice = false) {
  $('operator-guide').hidden = true;
  $('operator-setup').onclick = null;
  if (!preserveNotice) publishNotice.hidden = true;
  if (demoMode) $('practice-guide').hidden = $('practice-help').hidden = true;
  if (practiceMode) $('practice-recover').hidden = true;
  if (pendingDelegation) setDelegationHint();
  pilot?.empty();
  identity?.setWritable(false);
  jobs = {};
  lastId = '';
  unmountAccess?.();
  unmountAccess = null;
  $('access-console').replaceChildren();
  $('access-console').hidden = $('my-access').hidden = true;
  $('my-access').open = false;
  $('permission-filter').value = '';
  $('access-summary').replaceChildren();
  $('access-rules').replaceChildren();
  $('targets').replaceChildren();
  document.querySelector('h1').textContent = '주소 탐색';
  document.title = '주소 탐색 · IPAtlas';
  $('views').hidden = $('plan-scope').hidden = $('plan-basis').hidden = $('plan-time').hidden = true;
  $('show-pools').hidden = $('show-followup').hidden = $('show-dashboard').hidden = $('dash-scope').hidden = true;
  $('show-probes').hidden = true;
  $('show-probe-settings').hidden = true;
  $('show-probe-settings').setAttribute('aria-pressed', 'false');
  $('show-requests').hidden = true;
  $('show-requests').setAttribute('aria-pressed', 'false');
  $('show-probes').setAttribute('aria-pressed', 'false');
  $('plan-range').replaceChildren();
  $('find').hidden = false;
  document.querySelector('.toolbar').hidden = false;
  $('find').inert = true;
  dismissChange();
  $('review').hidden = $('request').hidden = true;
  for (const channel of channels.keys()) cancel(channel);
  clearBlocks();
  clearMap();
  session = null;
  $('vrf').replaceChildren();
  $('vrf').disabled = true;
  $('filters').hidden = true;
  $('up').hidden = true;
  $('filters').reset();
  $('find').reset();
  $('history').reset();
  $('search-error').textContent = '';
  $('message').textContent = '접근 범위를 확인하고 있습니다.';
  $('access').textContent = '';
}

function reconnect(status, channel, probeRejected = false) {
  if (status === 401) publishNotice.hidden = true;
  else if (channel === 'publish') publishNotice.hidden = false;
  // A guided practice return owns the target. A policy change must discard
  // that route and defer all reads, not restore it as a normal bookmark.
  if (practiceMode && ['map', 'blocks', 'pools'].includes(channel)) {
    return connect(true, () => {
      $('query').value = '';
      $('search-error').textContent = '권한 정책이 변경되어 자동 선택을 중단했습니다. VRF와 조회 권한을 확인한 뒤 다시 조회하세요.';
    });
  }
  // Retire drafts and export jobs, but revalidate the same user's explicit
  // map or report link against the new session before selecting anything.
  const keepLink = status !== 401 && !pilotMode && ['', 'dashboard', 'plan', 'requests', 'probe-settings'].includes(state.view) &&
    new URLSearchParams(location.search).has('vrf');
  connect(true, null, {keepLink, probeRejected});
}

function operatorView(data) {
  const params = new URLSearchParams(location.search);
  const setup = !data.vrfs.length || params.get('view') === 'setup';
  const open = (view, vrf) => location.assign('/?' + new URLSearchParams({view, vrf}));
  $('operator-guide').hidden = false;
  $('operator-setup').hidden = setup;
  $('operator-setup').onclick = () => {
    if (!publishing && session === data && data.vrfs.includes(state.vrf)) open('setup', state.vrf);
  };
  if (setup) return {vrf: params.get('vrf') ?? undefined, open: vrf => open('pools', vrf)};
  // Start at the management workflow without overriding an explicit bookmark.
  if (!params.size) history.replaceState(null, '', '/?' + new URLSearchParams({view: 'pools', vrf: data.vrfs[0]}));
  return null;
}

function connect(reset = false, afterConnect, {keepLink = false, probeRejected = false} = {}) {
  // A toolbar refresh is not an identity switch. Retire all old callbacks
  // immediately; restore the receipt or unresolved key only after reauth.
  if (reset || pilotMode) refreshingExports = null;
  else if (session) refreshingExports = allowed('export') ? {owner: session, jobs} : null;
  if (reset && !keepLink) history.replaceState(null, '', location.pathname);
  clearSession(true);
  if (demoMode && !actor) {
    document.querySelector('.toolbar').hidden = true;
    $('practice-guide').hidden = !practiceMode;
    const defaultRole = smallSiteMode ? demoRoles.get('maker').label : '대역 관리자';
    $('message').textContent = `${defaultRole}를 사용할 수 없습니다. 상단의 체험 사용자를 선택하세요.`;
    return;
  }
  api('session', 'session', null, data => {
    if (pilotMode) {
      requireData(['soc', 'security'].includes(data.subject) && data.write_enabled === false &&
        data.vrfs.every(v => v === 'core') && data.actions.every(a => ['read', 'history'].includes(a)));
      actor = data.subject;
    }
    if (data.subject !== actor) publishNotice.hidden = true;
    requireData(data.subject === actor && Array.isArray(data.actions) && Array.isArray(data.vrfs));
    if (!validScopes(data) || (Object.hasOwn(data, 'single_operator') &&
        (!accountMode || data.single_operator !== true || data.subject !== 'access' || data.write_enabled !== true ||
         !data.actions.includes('manage_access') || data.actions.includes('approve') ||
         data.grants.length !== data.vrfs.length || !data.grants.every(g => g.group_id === 'single:operator' &&
           g.cidr === data.vrf_scopes[g.vrf] && g.department_code === null && g.actions.includes('request'))))) {
      refreshingExports = null;
      $('message').textContent = 'VRF 관리 범위를 확인할 수 없습니다. 새로고침 후 다시 확인하세요.';
      return;
    }
    const previous = refreshingExports?.owner;
    if (previous && previous.revision === data.revision && sameGrants(previous, data)) jobs = refreshingExports.jobs;
    refreshingExports = null;
    session = data;
    if (practiceTransfer) $('practice-recover').hidden = false;
    if (demoMode) {
      $('practice-help').hidden = practiceMode || data.write_enabled;
      $('practice-guide').hidden = !practiceMode || !data.write_enabled;
      if (quickPractice) $('practice-guide').querySelector('strong').textContent = canQuickApply() ?
        '기능 검증 · 합성 데이터 · 미리보기 후 즉시 적용 가능' : '기능 검증 · 합성 데이터';
      $('practice-access').hidden = allowed('manage_access');
      $('practice-pools').hidden = actor === 'manager';
    }
    const manageAccount = identity?.setWritable(data.write_enabled);
    const operatorSetup = singleOperator() ? operatorView(data) : null;
    if (allowed('manage_access') && (!singleOperator() || operatorSetup)) {
      const title = operatorSetup ? 'VRF·부서 설정' : '권한 관리';
      document.querySelector('h1').textContent = title;
      document.title = title + ' · IPAtlas';
      document.querySelector('.toolbar').hidden = true;
      $('message').textContent = '';
      $('access').textContent = operatorSetup ? '1인 운영' : data.write_enabled ? '정책 편집' : '읽기 전용';
      $('access-console').hidden = false;
      unmountAccess = mountAccess($('access-console'), api, accountMode ? null : switchUser, manageAccount,
        $('access-views'), practiceMode, demoMode ? syncDemoRoles : null, operatorSetup);
      return;
    }
    if (singleOperator()) {
      optionalNotes('선택 · 비우면 내부 번호 자동 생성');
      $('show-requests').querySelector('span').textContent = $('show-requests').title = 'IP 변경 내역';
      $('review').querySelector('span').textContent = $('review').title = '변경 이력';
      $('permission-filter').querySelector('[value=request]').textContent = '직접 적용';
      $('permission-filter').querySelector('[value=approve]').hidden = true;
      $('inbox').setAttribute('aria-label', '개별 IP 변경 이력');
      $('change-id-label').textContent = '변경 ID';
      $('lookup').textContent = '변경 조회';
      $('change-id').placeholder = '변경 ID';
    }
    $('permission-filter').querySelector('[value=manage_probes]').hidden = !data.vrfs.some(managesProbes);
    myAccess();
    if (!allowed('read') || !data.vrfs.length) {
      $('message').textContent = '조회 권한이 없습니다. 권한 관리자에게 그룹 소속을 확인하세요.';
      return;
    }
    $('find').inert = false;
    $('views').hidden = false;
    $('show-dashboard').hidden = pilotMode;
    $('show-followup').hidden = data.followup !== true;
    $('review').hidden = !allowed('approve') && !allowed('request');
    $('vrf').replaceChildren(...data.vrfs.map(vrf => new Option(vrf, vrf)));
    $('vrf').disabled = false;
    $('access').textContent = singleOperator() ? '1인 운영' :
      data.write_enabled && (allowed('request') || allowed('approve')) ? '변경 허용' :
        data.write_enabled && data.vrfs.some(managesProbes) ? 'Probe 운영' : '읽기 전용';
    if (rehearsal) {
      $('access').textContent = data.write_enabled ? '전환 훈련 · lab 10.10.10.128/28 제한 할당' : '전환 훈련 · 읽기 전용';
      $('review').hidden = !data.write_enabled;
    }
    pilot?.status();
    // Guided navigation owns the first read. A concurrent default map could
    // retire the receipt or silently replace an inaccessible return target.
    restore({deferMap: Boolean(afterConnect || practiceTransfer), resetReport: reset && keepLink, probeRejected});
    if (practiceTransfer) {
      const own = actor === practiceTransfer.requester;
      if (allowed(own ? 'request' : 'approve')) reviewPool(practiceTransfer.id, true);
      else $('search-error').textContent = own ? '신청자의 권한을 확인하세요.' : '승인자의 권한을 확인하세요.';
    } else if (practiceMode && data.write_enabled) afterConnect?.();
  }, (error, code) => {
    if (code === 'UNAUTHENTICATED') publishNotice.hidden = true;
    if (code === 'UNAUTHENTICATED' || code === 'FORBIDDEN') refreshingExports = null;
    $('message').textContent = error;
    if (practiceTransfer) $('practice-recover').hidden = false;
  });
}

// Snapshot the fixed options before an explicit directory switch can add a custom user.
const demoRoles = demoMode ? new Map([...$('actor').options].map(option => [option.value, option])) : null;
function syncDemoRoles(users) {
  setDemoRoles(new Set(users.filter(u => u.enabled).map(u => u.subject)));
}

function setDemoRoles(available) {
  for (const [subject, option] of demoRoles) option.disabled = !available.has(subject);
  if (practiceMode) {
    $('practice-pools').disabled = !available.has('manager');
    $('practice-access').disabled = !available.has('access');
  }
}

function switchUser(subject, afterConnect) {
  if (accountMode || pilotMode || publishing || !/^[a-z][a-z0-9_-]{0,31}$/.test(subject)) return;
  if (demoRoles?.get(subject)?.disabled) {
    $('actor').value = actor;
    return;
  }
  if (subject !== actor) publishNotice.hidden = true;
  if (practiceTransfer && (afterConnect || (subject !== 'approver' && subject !== practiceTransfer.requester))) practiceTransfer = null;
  actor = subject;
  $('actor').querySelector('[data-custom]')?.remove();
  if (![...$('actor').options].some(opt => opt.value === actor)) {
    const option = new Option(actor, actor);
    option.dataset.custom = 'true';
    $('actor').add(option);
  }
  $('actor').value = actor;
  connect(true, afterConnect);
}
if (demoMode && document.body.dataset.demoRoles !== undefined) {
  setDemoRoles(new Set(document.body.dataset.demoRoles.split(' ')));
  if (demoRoles.get(actor).disabled) actor = '';
}
function optionalNotes(ticketHint) {
  for (const scope of [document, $('pool-template').content]) {
    const prefix = scope === document ? '' : 'pool-';
    const ticket = scope.getElementById(prefix + 'ticket'), reason = scope.getElementById(prefix + 'reason');
    ticket.required = reason.required = false;
    ticket.placeholder = ticketHint;
    reason.placeholder = '선택 · 비우면 작업명으로 기록';
  }
}
if (practiceMode) {
  optionalNotes('선택 · 비우면 검증 번호 자동 생성');
  $('practice-access').onclick = () => switchUser('access');
  $('practice-recover').onclick = () => { if (practiceTransfer) switchUser(practiceTransfer.requester); };
  $('practice-pools').onclick = () => actor === 'manager' ? openPoolView() : switchUser('manager', openPoolView);
}
if (!accountMode) {
  $('actor').value = actor;
  $('actor').onchange = () => switchUser($('actor').value);
}
$('show-pools').onclick = () => {
  if (canViewPools(state.vrf) && state.view !== 'pools') {
    navigate(initialView(state.vrf, 'pools'));
  }
};
$('show-dashboard').onclick = () => {
  if (!pilotMode && state.view !== 'dashboard') navigate({view: 'dashboard', basis: '', range: state.range});
};
$('show-requests').onclick = () => {
  if (canViewRequests() && state.view !== 'requests') navigate(initialView(state.vrf, 'requests'));
};
$('show-probes').onclick = () => {
  if (canViewProbes(state.vrf) && state.view !== 'probes') navigate(initialView(state.vrf, 'probes'));
};
$('show-probe-settings').onclick = () => {
  if (managesProbes(state.vrf) && state.view !== 'probe-settings') navigate(initialView(state.vrf, 'probe-settings'));
};
$('show-plan').onclick = () => {
  if (state.view !== 'plan') navigate({view: 'plan', basis: 'department', range: ''});
};
$('show-followup').onclick = () => {
  if (session?.followup === true && state.view !== 'followup') navigate({...initial, ...handoverRange, view: 'followup'});
};
$('show-map').onclick = () => {
  if (!state.view) return;
  navigate({...mapView, ...mapSelection(state.vrf, state.cidr, state.ip, state.group_by)});
};
window.addEventListener('popstate', () => {
  if (pilotMode && !session) {
    history.replaceState(null, '', location.pathname);
    return;
  }
  if (publishing) save();
  else restore();
});
$('vrf').onchange = () => {
  const vrf = $('vrf').value;
  if (!session?.vrfs.includes(vrf)) return;
  // Only address exploration has a visible map or rollup to carry across VRFs.
  const {cidr, ip, group_by} = state.view ? initialView(vrf, state.view) : state;
  const selection = mapSelection(vrf, cidr, ip, group_by);
  if (state.view === 'pools') return navigate({...initial, ...selection, view: canViewPools(vrf) ? 'pools' : ''});
  if (state.view === 'probe-settings') {
    return navigate({...initial, ...selection, view: managesProbes(vrf) ? 'probe-settings' : ''});
  }
  if (state.view === 'probes') return navigate(initialView(vrf, 'probes'));
  if (state.view === 'requests') return navigate(initialView(vrf, 'requests'));
  if (state.view === 'dashboard') return navigate({...initial, ...selection, view: 'dashboard'});
  if (state.view === 'plan') return navigate({...initial, ...selection, view: 'plan', basis: state.basis});
  navigate({...selection, as_of: '', ...noFilter});
};
for (const [field, labels] of Object.entries({allocation, activity})) {
  for (const [code, label] of Object.entries(labels)) $(field).add(new Option(label, code));
  $('by-' + field).onclick = () => {
    state.mode = field;
    save(true);
    for (const key of ['allocation', 'activity']) $('by-' + key).setAttribute('aria-pressed', String(key === field));
    const buttons = cells();
    for (const row of rows) buttons[octet(row.ip)].className = row[field];
  };
}
$('filters').onsubmit = event => {
  event.preventDefault();
  const local = $('as-of-input').value;
  let as_of = '';
  if (local && allowed('history')) {
    as_of = state.as_of && !timeEdited ? state.as_of : isoTime(local);
    if (!utc(as_of)) {
      $('search-error').textContent = invalidTime;
      return;
    }
  }
  navigate({department_code: $('department').value.trim(), allocation: $('allocation').value,
    activity: $('activity').value, as_of});
};
$('clear-filters').onclick = () => navigate(noFilter);
$('now').onclick = () => navigate({as_of: ''});

// Even a rejected submission supersedes the pending address lookup.
function retireFind() {
  if (!channels.has('find')) return;
  cancel('find');
  $('message').textContent = '';
}
$('query').oninvalid = retireFind; // Native required validation precedes submit.
$('find').onsubmit = event => {
  event.preventDefault();
  if (!session) return;
  retireFind();
  const value = $('query').value.trim();
  const net = network(value);
  const scope = session.vrf_scopes[state.vrf];
  if (state.view === 'dashboard' || state.view === 'plan') {
    const range = validIP(value) ? region(value) : value;
    if (!reportWindows(state.vrf).visible(range)) {
      $('search-error').textContent = '조회 권한이 있는 IPv4 주소 또는 정렬된 /16 분석 범위를 입력하세요.';
      return;
    }
    return navigate({range});
  }
  if (net && !contains(scope, value)) return scopeError();
  if (net?.bits >= 24) return navigate({cidr: value, ip: inside(state.ip, value) ? state.ip : '', group_by: ''});
  if (net) return openStats(value);
  const ip = /^\d+$/.test(value) ? prefix(state.cidr) + value : value;
  if (!validIP(ip)) {
    $('search-error').textContent = 'IPv4, 끝자리(0~255) 또는 정렬된 CIDR(/0~23 통계, /24~32 지도)을 입력하세요.';
    return;
  }
  if (!intersects(scope, `${ip}/32`)) return scopeError();
  cancel('map');
  clearMap();
  $('search-error').textContent = '';
  $('message').textContent = '주소를 확인하고 있습니다.';
  api('find', 'addresses', present({vrf: state.vrf, ip, as_of: state.as_of}), data => {
    requireData(data.vrf === state.vrf && data.items.length === 1 && data.items[0].ip === ip);
    validateRow(data.items[0], state.vrf);
    navigate({ip, cidr: mapBlock(state.vrf, ip), group_by: '', ...noFilter});
  }, error => { clearBlocks(); $('message').textContent = error; });
};

function openStats(cidr) {
  navigate({cidr, group_by: defaultGroup(cidr), ip: '', as_of: '', allocation: '', activity: ''});
}
$('up').onclick = () => openStats(session.vrf_scopes[state.vrf]);
$('group-by').onchange = () => navigate({group_by: $('group-by').value});

function statsRow(key, totals, footer = false) {
  const tr = node('tr'), th = node('th');
  th.scope = 'row';
  const group = state.group_by;
  const label = key ?? (group === 'total' ? '전체' : group === 'department' ? '미지정' : '미지정·비공개');
  if (!footer && ['block', 'department'].includes(group)) {
    const link = node('button', label);
    link.onclick = () => {
      if (!link.isConnected) return;
      if (group === 'department') navigate({department_code: key ?? '-', group_by: 'block'});
      else navigate({cidr: key, ip: '', group_by: ''});
    };
    th.append(link);
  } else th.textContent = footer ? '합계' : label;
  tr.append(th);
  const usable = totals.total - totals.BLOCKED;
  const fields = ['total', 'ASSIGNED', 'RESERVED', 'BLOCKED', 'FREE', 'SEEN', 'QUIET', 'UNKNOWN',
    'assignedSeen', 'assignedUnknown'];
  tr.append(...fields.map(field => node('td', totals[field].toLocaleString('ko-KR'))),
    node('td', usable ? (100 * totals.ASSIGNED / usable).toFixed(1) + '%' : '—'));
  return tr;
}

// Keep the native selector (and keyboard focus) across map reads within one VRF.
let blockVrf, blockRange, stopBlockClock, stopStatsClock;
function clearBlocks() {
  cancel('blocks');
  stopBlockClock?.();
  stopBlockClock = null;
  blockVrf = null;
  $('blocks').hidden = true;
  $('block').replaceChildren();
  $('block-info').replaceChildren();
}

function syncBlocks() {
  if (session.integrated !== true || state.group_by || state.as_of) {
    return clearBlocks();
  }
  const {vrf} = state, scope = session.vrf_scopes[vrf];
  const cidr = network(scope).bits < 16 ? region(state.cidr) : scope;
  if (blockVrf === vrf && blockRange === cidr) {
    $('block').value = state.cidr;
    return;
  }
  clearBlocks();
  blockVrf = vrf;
  blockRange = cidr;
  api('blocks', 'rollups', {vrf, cidr, group_by: 'block'}, (data, receivedAt) => {
    const {keys, groups} = aggregate(data, vrf, 'block');
    requireData(keys.length);
    const options = keys.map(key => {
      const count = groups.get(key).total;
      requireData(intersects(cidr, key) && count <= 256);
      const target = contains(scope, key) ? key : scope;
      return new Option(`${target} · 관리 ${count}개`, target);
    });
    $('block').replaceChildren(...options);
    $('block').value = state.cidr;
    stopBlockClock = showPublication($('block-info'), `필터 적용 전 · ${stamp(data.as_of)} 기준 · 세대 ${data.generation}`,
      data.lag_seconds, receivedAt);
    $('blocks').hidden = false;
  }, clearBlocks);
}
$('block').onchange = () => {
  if ($('block').value && blockVrf === state.vrf) navigate({cidr: $('block').value, ip: '', group_by: ''});
};

function renderStats(data, receivedAt) {
  const {keys, groups, totals} = aggregate(data, state.vrf, state.group_by);
  if (state.group_by === 'block') requireData(keys.every(key => intersects(state.cidr, key)));
  $('rollups').tBodies[0].replaceChildren(...keys.map(key => statsRow(key, groups.get(key))));
  $('rollups').tFoot.replaceChildren(statsRow(null, totals, true));
  $('rollups').hidden = !groups.size;
  stopStatsClock = showPublication($('generation'), `${stamp(data.as_of)} 기준 · 세대 ${data.generation}`,
    data.lag_seconds, receivedAt, '새로고침 후 최신 상태는 주소 지도에서 확인하세요.');
  $('message').textContent = groups.size ? '' : '조회 결과가 없습니다. 대역과 필터를 확인하세요.';
}

function loadStats() {
  const {vrf, cidr, department_code, group_by} = state;
  save();
  // Exports use the current ledger, even before the first published rollup.
  if (!pilotMode && !rehearsal && allowed('export')) showOperations();
  $('stats').hidden = false;
  $('stats-title').textContent = `${vrf} · ${cidr} 통계`;
  $('group-by').value = group_by;
  $('column').textContent = $('group-by').selectedOptions[0].textContent;
  $('message').textContent = '집계를 확인하고 있습니다.';
  api('stats', 'rollups', present({vrf, cidr, group_by, department_code}), renderStats,
    error => { $('message').textContent = error; });
}

function historyReview(items, list) {
  const missing = items.filter(entry => entry.item === null).length;
  const gaps = items.filter(entry => entry.item && incomplete(entry.item));
  const seen = gaps.filter(entry => entry.item.activity === 'SEEN').length;
  const panel = node('div', '', 'history-review');
  panel.append(node('strong', missing === items.length ? '수집 상태 확인 불가' :
    `수집 불완전 ${gaps.length}구간 · 그중 관측 ${seen}구간`),
    node('p', `원장 공백 ${missing}구간 · 수집 판정에서 제외`));
  if (missing + gaps.length && missing + gaps.length < items.length) {
    const label = node('label'), check = node('input');
    check.type = 'checkbox';
    check.onchange = () => {
      for (const entry of list.querySelectorAll('[data-covered]')) entry.hidden = check.checked;
    };
    label.append(check, '점검 구간만 보기');
    panel.append(label);
  }
  return panel;
}

function validateHistory(data, query, limit = 500) {
  requireData(data.ip === query.ip && data.vrf === query.vrf && utc(data.as_of) &&
    timeKey(query.to) <= timeKey(data.as_of) && Array.isArray(data.items) && data.items.length > 0 && data.items.length <= limit);
  // A ledger gap must be explicit. Never summarize a partial or overlapping partition.
  let expected = timeKey(query.from);
  let previousKnown = null;
  for (const {from, to, item, code} of data.items) {
    requireData(utc(from) && utc(to) && timeKey(from) === expected && expected < timeKey(to));
    expected = timeKey(to);
    if (item === null) {
      requireData(code === 'HISTORY_INCOMPLETE');
      continue;
    }
    validateRow(item, query.vrf);
    requireData(item.ip === query.ip && code === null);
    validateEvidence(item, micros(from), micros(to) - 1n);
    const seen = item.last_seen === null ? null : timeKey(item.last_seen);
    const source = item.source;
    // A ledger gap can contain new evidence, but cannot erase the last observation.
    if (previousKnown) {
      requireData(seen === previousKnown.seen ? source === previousKnown.source :
        seen !== null && seen >= previousKnown.end);
    }
    previousKnown = {seen, source, end: expected};
  }
  requireData(expected === timeKey(query.to));
}

function showHistory(data, query) {
  validateHistory(data, query);
  const content = document.createDocumentFragment();
  content.append(node('p', `${stamp(data.as_of)} 기준 · ${data.items.length}개 구간`));
  const list = node('div');
  for (const {from, to, item, code} of data.items) {
    const heading = `${exactStamp(from)} ~ ${exactStamp(to)}`;
    if (item === null) {
      list.append(node('p', `${heading} · ${labels[code]}`, 'notice'));
      continue;
    }
    const entry = node('div'), section = node('details'), body = node('div');
    if (item.covered) entry.dataset.covered = 'true';
    const toggle = node('summary', `${heading} · ${item.department ?? '미지정'} · ${allocation[item.allocation]} · ${activity[item.activity]}`);
    if (incomplete(item)) toggle.append(node('span', ' · 수집 불완전', 'history-gap'));
    section.append(toggle, body);
    section.ontoggle = () => body.replaceChildren(...(section.open ? evidence(item) : []));
    const link = node('button', '이 시점으로 조회');
    link.setAttribute('aria-label', `이 시점으로 조회 · ${exactStamp(from)}`);
    link.onclick = () => { if (link.isConnected && !entry.hidden) navigate({...noFilter, as_of: from}); };
    entry.append(section, link);
    list.append(entry);
  }
  if (accountMode) content.append(historyReview(data.items, list));
  content.append(list);
  $('timeline').replaceChildren(content);
  $('timeline').focus();
}

$('history').oninput = clearTimeline;
$('history').onsubmit = event => {
  event.preventDefault();
  if (!state.ip || $('history').hidden || !allowed('history')) return;
  const from = isoTime($('from').value), to = isoTime($('to').value);
  cancel('history');
  if (!utc(from) || !utc(to)) {
    $('timeline').textContent = invalidTime;
    return;
  }
  const span = Date.parse(to) - Date.parse(from);
  if (span <= 0 || span > 366 * day) {
    $('timeline').textContent = '시작 이후 366일 이내의 종료 시각을 입력하세요.';
    return;
  }
  $('timeline').textContent = '이력을 불러오고 있습니다.';
  const query = {vrf: state.vrf, ip: state.ip, from, to};
  api('history', 'history', query, data => showHistory(data, query),
    error => { $('timeline').textContent = error; });
};
function nextIP(ips) {
  return ips.find(ip => octet(ip) > octet(state.ip)) || ips[0];
}
function selectNext(candidates) {
  const next = nextIP(candidates.map(row => row.ip));
  if (next) select(next, true);
}
$('next').onclick = () => selectNext(rows.filter(flagged));
$('to-detail').onclick = () => $('details').focus();
$('back').onclick = () => select(state.ip, true);

$('map').addEventListener('click', event => {
  if (event.target.matches('button:enabled')) select(event.target.dataset.ip);
});
$('map').addEventListener('keydown', event => {
  if (event.key === 'Home' || event.key === 'End') {
    event.preventDefault();
    return select(rows.at(event.key === 'Home' ? 0 : -1).ip, true);
  }
  const delta = {ArrowLeft: -1, ArrowRight: 1, ArrowUp: -16, ArrowDown: 16};
  if (!Object.hasOwn(delta, event.key)) return;
  event.preventDefault();
  const jump = delta[event.key];
  const buttons = cells();
  for (let i = octet(event.target.dataset.ip) + jump; i >= 0 && i < 256; i += jump) {
    const target = buttons[i];
    if (!target.disabled) return select(target.dataset.ip, true);
  }
});
// Bind the dialog to one immutable selection, then to the server's reviewed change ID.
const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;
let selected, preview, review, lastId = '', publishing = false;
let poolDraftOwner = null;
// Only the active practice handoff survives a failed role switch. No cached body or authorization.
let practiceTransfer = null, guidedReview = false;
let pendingDelegation = null;
let inbox, inboxActive = false;
const changeReceipt = mountChangeReceipt($('diff'), $('approve'), {
  node, facts, requireData, integer, uuid, stamp, exactStamp, accountMode, rehearsal,
  isPublishing: () => publishing,
  remember(id) {
    if (practiceTransfer?.id === id) {
      practiceTransfer = null;
      $('practice-recover').hidden = true;
    }
    lastId = id;
  },
});

function canHandoff() {
  return practiceMode && session?.write_enabled && actor !== 'approver' && !demoRoles.get('approver').disabled;
}

function canQuickApply() {
  if (singleOperator()) return session.write_enabled && allowed('request');
  return quickPractice && canHandoff() && session.subject === 'manager' && allowed('request');
}

function showQuickReceipt(result, timing, {hash, count}) {
  requireData(result.status === 'APPLIED' && result.requester === session.subject && result.diff_hash === hash &&
    result.affected_count === count && integer(result.audit_id) && result.audit_id > 0 && typeof result.change_id === 'string');
  showChange(result, timing);
  $('diff').querySelector('h3').append(singleOperator() ? ' · 직접 적용' : ' · 검증용 자동 처리');
}

function reloadDelegation(target) {
  navigate({...initial, ...target}, {appliedIp: target.ip, keepReceipt: true});
}

// Only the latest unanswered delegation survives dialog dismissal, never its draft or notes.
function setDelegationHint(hint = null) {
  $('practice-delegation')?.remove();
  pendingDelegation = hint;
  if (!hint) return;
  const box = node('div'), button = node('button', '위임 결과 확인');
  box.id = 'practice-delegation';
  button.type = 'button';
  button.onclick = lookupDelegation;
  box.append(node('p', `결과를 확인하지 못한 최근 위임 1건(${hint.target.vrf} · ${hint.cidr} → ${hint.department})의 ` +
    '조회 정보만 이 탭에 임시 보관합니다. 새로고침이나 역할 전환 시 사라집니다.'), button);
  $(singleOperator() ? 'operator-guide' : 'practice-guide').append(box);
}

function lookupDelegation({currentTarget}) {
  const hint = pendingDelegation;
  if (!hint || currentTarget !== $('practice-delegation')?.querySelector('button') ||
      publishing || $('change').open || !canQuickApply()) return;
  dismissChange();
  $('draft').hidden = $('lookup-form').hidden = true;
  $('change-title').textContent = '위임 결과 확인';
  $('diff').textContent = '위임 영수증을 조회하고 있습니다.';
  $('change').showModal();
  api('change', singleOperator() ? 'operator/receipt' : 'practice/receipt', null, (result, timing) => {
    if (pendingDelegation !== hint || !canQuickApply() || !$('change').open) return;
    const p = result.payload;
    requireData(p.action === 'DELEGATE' && p.vrf === hint.target.vrf && p.cidr === hint.cidr &&
      inside(hint.target.ip, p.cidr) && p.department_code === hint.department && p.policy_version === hint.policy &&
      typeof p.reason === 'string' && typeof p.ticket === 'string' && Object.keys(p).length === 7);
    showQuickReceipt(result, timing, hint);
    setDelegationHint();
    reloadDelegation(hint.target);
  }, () => {
    if (pendingDelegation === hint) changeError('위임 결과를 확인하지 못했습니다. 미적용을 뜻하지 않습니다. 창을 닫고 다시 확인하세요.');
  }, null, hint.key);
}

function clearDiff() {
  cancel('change');
  poolDraftOwner = null;
  inboxActive = false;
  inbox?.reset();
  changeReceipt.stop();
  preview = review = null;
  $('diff').replaceChildren();
  $('change-error').textContent = '';
  $('submit-change').hidden = $('approve').hidden = true;
  $('submit-change').textContent = '승인 요청';
}

function dismissChange() {
  if (publishing) return;
  guidedReview = false;
  cancel('targets');
  $('targets').replaceChildren();
  $('change').close();
  clearDiff();
  inbox = null;
  $('inbox').hidden = true;
  $('inbox').replaceChildren();
  $('draft').reset();
  $('lookup-form').reset();
  $('editor').disabled = false;
  $('target').textContent = '';
  $('usage-guide').hidden = $('purpose-help').hidden = true;
  $('usage-guide').textContent = '';
  $('release-guide').hidden = true;
  $('release-guide').replaceChildren();
  $('reservation-guide').hidden = true;
  $('reservation-guide').textContent = '';
  $('action').removeAttribute('aria-describedby');
  selected = null;
}

function draftActions(row) {
  if (rehearsal) return ['ASSIGN'];
  if (row.release?.manual || row.release?.blocked) {
    const options = row.pool_managed ? [] : ['DELEGATE'];
    if (row.release.manual) options.unshift(row.release_hold ? 'FINALIZE' : 'RELEASE');
    return options;
  }
  if (row.pool_managed === true) {
    if (row.release_hold) return row.release.early ? ['COMPENSATE'] : ['FINALIZE', 'COMPENSATE'];
    return row.allocation === 'FREE' ? ['ASSIGN', 'RESERVE'] : ['RELEASE'];
  }
  const options = ['ASSIGN', 'RESERVE', 'RELEASE', 'DELEGATE'];
  if (row.release_hold) options.push('FINALIZE', 'COMPENSATE');
  return options;
}

// Only rule out periods already invalid at the ledger snapshot. The server
// checks actual time again at preview, submission and approval.
function reservationDraft() {
  const start = $('valid-from'), end = $('valid-to');
  if (!utc(selected.mapAt)) return {error: '조회 시각을 확인할 수 없습니다. 창을 닫고 새로고침하세요.'};
  for (const field of [start, end]) {
    if (field.validity.badInput || (field.value && (!field.validity.valid || !/^\d{4}-/.test(field.value)))) {
      return {error: invalidTime};
    }
  }
  const from = start.value ? isoTime(start.value) : null;
  const to = end.value ? isoTime(end.value) : null;
  const basis = timeKey(selected.mapAt);
  if (from && timeKey(from) <= basis) return {error: '예약 시작은 조회 시각 이후로 지정하거나 비워 두세요.'};
  if (!to) return {error: '예약 종료 시각을 입력하세요.'};
  if (from && timeKey(to) <= timeKey(from)) return {error: '예약 종료는 시작보다 늦게 지정하세요.'};
  if (timeKey(to) <= basis) return {error: '예약 종료는 조회 시각 이후로 지정하세요.'};
  return {period: from ? {valid_from: from, valid_to: to} : {valid_to: to}};
}

function reservationGuide(active) {
  const guide = $('reservation-guide');
  const {error, period} = active ? reservationDraft() : {};
  const note = active ? error || reservationNote(period, singleOperator()) : '';
  guide.hidden = !active;
  guide.classList.toggle('wait', Boolean(error));
  if (guide.textContent !== note) guide.textContent = note;
  return period;
}

// Generate only at preview time. Retries use the exact reviewed payload.
function changeNotes(action, prefix = '') {
  const reason = $(prefix + 'reason').value.trim(), ticket = $(prefix + 'ticket').value.trim();
  if (singleOperator()) return {reason: reason || `1인 운영 · ${actions[action]}`, ticket: ticket || `SOLO-${crypto.randomUUID()}`};
  if (!practiceMode) return {reason, ticket};
  return {reason: reason || `기능 검증 · ${actions[action]}`, ticket: ticket || `TEST-${crypto.randomUUID()}`};
}

function manualReturn(action) {
  return selected.release?.manual && ['RELEASE', 'FINALIZE'].includes(action);
}

function manualReturnReady(row) {
  return $('force-return').checked && $('release-checks').checked && $('reason').value.trim() &&
    $('force-target').value === `${row.vrf}/${row.ip}`;
}

function actionFields() {
  const action = $('action').value;
  const ready = draftActions(selected).includes(action);
  const manual = ready && manualReturn(action);
  $('release-guide').hidden = !selected.release || action === 'DELEGATE';
  if ($('release-guide').hidden) $('action').removeAttribute('aria-describedby');
  else $('action').setAttribute('aria-describedby', 'release-guide');
  $('manual-return').hidden = $('force-return').disabled = $('force-target').disabled = !manual;
  $('force-label').textContent = manual ? `${selected.vrf}/${selected.ip}` : '';
  $('reason').required = manual || !(singleOperator() || practiceMode);
  $('reason').placeholder = manual ? '미사용 확인 방법과 강제 처리 사유 (필수)' :
    $('reason').required ? '예: 신규 서비스 오픈으로 IP 1개 필요' : '선택 · 비우면 작업명으로 기록';
  const active = {reason: true, ticket: true, delegate: action === 'DELEGATE',
    'target-department': !Object.hasOwn(transitionNotes, action),
    purpose: ['ASSIGN', 'RESERVE'].includes(action), 'valid-to': action === 'RESERVE', 'valid-from': action === 'RESERVE',
    'release-checks': ['RELEASE', 'FINALIZE'].includes(action)};
  $('release-note').textContent = transitionNote(action, singleOperator());
  $('release-note').hidden = !ready || !transitionNotes[action];
  for (const [id, enabled] of Object.entries(active)) {
    $(id).disabled = $(id).parentElement.hidden = !ready || !enabled;
  }
  const reserving = accountMode && ready && action === 'RESERVE';
  const usage = ready && active.purpose && selected.pool_managed === true;
  $('target-label').textContent = usage ? '사용 부서 코드 (배정 부서로 고정)' : '대상 부서 코드';
  $('purpose-help').hidden = !ready || !active.purpose;
  $('purpose-help').textContent = action === 'RESERVE' ? '예약 기간에 이 IP를 사용할 서비스명이나 장비명을 적으세요.' :
    '이 IP를 어디에 쓰나요? 서비스명이나 장비명을 적으세요. 적용 후 주소 상세에 표시됩니다.';
  $('usage-guide').hidden = !usage;
  $('change-title').textContent = manual ? selected.release.title :
    usage ? (action === 'ASSIGN' ? 'IP 사용 등록' : 'IP 예약') : '변경 미리보기';
  if (usage) {
    const guide = action === 'ASSIGN' ? (singleOperator() ? 'IP에 사용 부서와 용도를 등록합니다.' : '할당 승인 후 이 IP에 사용 부서와 용도가 등록됩니다.') :
      '예약은 정해진 기간에만 적용됩니다. 사용 등록과는 다릅니다.';
    $('usage-guide').textContent = guide + ' 최근 720시간 필수 관측이 충족되고 사용 흔적·보호·의존성·예정 구간이 없어야 합니다.' +
      (singleOperator() ? ' 미리보기에서 직접 적용하세요.' :
      canQuickApply() ? ' 미리보기 후 검증용 즉시 적용도 가능합니다.' :
      canHandoff() ? ' 신청 후 이 창에서 승인자로 전환할 수 있습니다.' :
      session.write_enabled ? ' 미리보기 후 다른 승인자에게 요청하세요. 승인 기한은 신청 후 최대 24시간입니다.' : ' 읽기 전용으로 미리보기만 가능합니다.');
  }
  const period = reservationGuide(reserving);
  $('preview').disabled = !ready || (reserving && !period) || (manual && !manualReturnReady(selected));
}

function departmentOptions(row) {
  const targets = $('targets');
  if (row.pool_managed) {
    targets.replaceChildren(new Option(row.managing_department_name || row.managing_department_code, row.managing_department_code));
    return;
  }
  // The directory is already part of the authorized pool snapshot. Partial
  // grants get only visible suggestions, never a broader directory request.
  if (poolGrant(row.vrf, 'request')) {
    api('targets', 'pools', {vrf: row.vrf}, page => {
      if (selected !== row) return;
      requireData(page.vrf === row.vrf && page.scope === session.vrf_scopes[row.vrf] &&
        Array.isArray(page.departments) && page.departments.length <= 256 &&
        page.departments.every(d => typeof d.code === 'string' && d.code.trim() && typeof d.name === 'string'));
      targets.replaceChildren(...page.departments.map(d => new Option(d.name, d.code)));
    }, () => { /* Suggestions are optional. Manual codes still require server validation. */ });
    return;
  }
  const grants = session.grants?.filter(g => g.vrf === row.vrf && g.actions.includes('request') &&
    intersects(g.cidr, `${row.ip}/32`)) || [];
  const codes = grants.some(g => g.department_code === null) ?
    rows.flatMap(r => [r.managing_department_code, r.department_code, r.using_department_code]) :
    grants.map(g => g.department_code);
  targets.replaceChildren(...[...new Set(codes.filter(Boolean))].sort().map(code => new Option(code, code)));
}

function openChange(isRequest, withInbox = false) {
  dismissChange();
  $('draft').hidden = !isRequest;
  $('lookup-form').hidden = isRequest;
  if (isRequest) {
    const row = rows.find(item => item.ip === state.ip);
    if (!canRequest(row) || assignmentHold(row)) return;
    selected = {...row, release: releaseReview(row)};
    const managed = selected.pool_managed === true;
    departmentOptions(selected);
    const options = draftActions(selected);
    $('action').disabled = !options.length;
    for (const option of $('action').options) {
      option.disabled = !options.includes(option.value);
      option.hidden = option.disabled && !(option.value === 'FINALIZE' && selected.release?.early);
    }
    if (selected.release) showRelease($('release-guide'), selected.release);
    $('target-department').readOnly = managed;
    if (managed) $('target-department').value = selected.managing_department_code;
    $('target').textContent = `${selected.vrf} · ${selected.ip} · ${allocation[selected.allocation]} · ` +
      department(selected.department, selected.department_code);
    $('delegate').value = state.cidr;
    if (selected.release_hold) $('action').value = selected.release?.early ? '' : 'FINALIZE';
    else $('action').value = ['ASSIGNED', 'RESERVED'].includes(selected.allocation) ? 'RELEASE' : 'ASSIGN';
    actionFields();
  } else {
    $('change-id').value = lastId;
    $('change-title').textContent = singleOperator() ? '변경 이력' : '요청 확인 · 승인';
    if (withInbox && !pilotMode && !rehearsal) {
      inbox = mountInbox($('inbox'), {session, vrf: state.vrf, api, node, stamp, actions, uuid, validIP, requireData,
        begin() {
          clearDiff();
          inboxActive = true;
          $('change-id').value = '';
        },
        select(row, vrf) {
          $('change-id').value = row.change_id;
          lookupChange(row, vrf);
        },
      });
    }
  }
  $('change').showModal();
  const field = $(!isRequest ? 'change-id' : $('usage-guide').hidden ? 'action' : 'purpose');
  (inbox ? $('inbox-vrf') : field.disabled ? $('close') : field).focus();
}

function previewPool(payload) {
  if (publishing || state.view !== 'pools' || payload.vrf !== state.vrf || !poolGrant(payload.vrf, 'request')) return;
  dismissChange();
  // Bind before the preview response, while there is no submit payload yet.
  poolDraftOwner = unmountPools;
  $('draft').hidden = $('lookup-form').hidden = true;
  $('change-title').textContent = '대역 변경 미리보기';
  $('change').showModal();
  requestPreview(payload);
}

function reviewPool(id, guided = false) {
  openChange(false);
  guidedReview = guided;
  $('change-id').value = id;
  $('lookup-form').requestSubmit();
}

function handoffToApprover(id, requester) {
  practiceTransfer = {id, requester};
  switchUser('approver');
}

function returnToRequester(requester, payload, pool) {
  const {vrf, ip, cidr} = payload;
  switchUser(requester, () => {
    if (pool ? canViewPools(vrf) : session.vrfs.includes(vrf)) {
      if (pool) navigate(initialView(vrf, 'pools'), {appliedPool: payload});
      else navigate({...initial, vrf, cidr: cidr || mapBlock(vrf, ip), ip: ip || ''}, {appliedIp: ip});
      $('main').focus();
    } else $('search-error').textContent = '신청자의 현재 조회 권한을 확인하세요.';
  });
}

function showChange(result, timing) {
  changeReceipt.show(result, timing, {
    direct: singleOperator(),
    own: result.requester === session.subject,
    writable: session.write_enabled,
    canApprove: session.write_enabled && allowed('approve') && review === result,
    onHandoff: canHandoff() ? handoffToApprover : null,
    onReturn: practiceMode && actor === 'approver' && result.requester !== actor && session.write_enabled &&
      !demoRoles.get(result.requester)?.disabled ?
      returnToRequester : null,
  });
}

function changeError(error) {
  $('diff').replaceChildren();
  $('change-error').textContent = error;
}

$('request').onclick = () => openChange(true);
$('review').onclick = () => openChange(false, true);
function closeChange() {
  if (publishing) return;
  const resume = guidedReview;
  dismissChange();
  if (resume) restore();
}
$('close').onclick = closeChange;
$('change').oncancel = event => { event.preventDefault(); closeChange(); };
$('draft').oninput = event => {
  if (event.target === $('action')) {
    $('release-checks').checked = $('force-return').checked = false;
    $('force-target').value = '';
  }
  clearDiff();
  actionFields();
};
$('draft').onsubmit = event => {
  event.preventDefault();
  if (publishing || !canRequest(selected)) return;
  clearDiff();
  const {vrf, ip, address_version, policy_version} = selected;
  const action = $('action').value;
  if (!draftActions(selected).includes(action)) return;
  const payload = {action, vrf, policy_version, ...changeNotes(action)};
  if (action === 'DELEGATE') {
    payload.cidr = $('delegate').value.trim();
    if (!inside(ip, payload.cidr)) return changeError('선택한 IP를 포함하는 정렬된 /24~32 대역을 입력하세요.');
  } else Object.assign(payload, {ip, address_version});
  if (!transitionNotes[action]) payload.department_code = $('target-department').value.trim();
  if (['FINALIZE', 'COMPENSATE'].includes(action)) {
    if (!selected.release_hold) return changeError('유예 중인 주소를 선택하세요.');
    payload.release_id = selected.release_hold.release_id;
  }
  if (['RELEASE', 'FINALIZE'].includes(action) && $('release-checks').checked) payload.checks = 'ASSET_DNS_SECURITY';
  if (manualReturn(action)) {
    if (!manualReturnReady(selected)) return;
    payload.reason = payload.reason.replace(/[\r\n\t]+/g, ' ');
    payload.force = 'MANUAL_UNUSED';
    payload.confirm_target = $('force-target').value;
  }
  if (['ASSIGN', 'RESERVE'].includes(action)) payload.purpose = $('purpose').value.trim();
  if (action === 'RESERVE' && accountMode) {
    const period = reservationGuide(true);
    if (!period) return;
    Object.assign(payload, period);
  } else if (action === 'RESERVE') {
    payload.valid_to = isoTime($('valid-to').value);
    if ($('valid-from').value) payload.valid_from = isoTime($('valid-from').value);
  }
  if (Object.values(payload).includes('')) return changeError('빈 항목을 확인하세요.');
  requestPreview(payload);
};

function matchesDraft(result, payload) {
  return result.requester === session.subject && Object.keys(result.payload).length === Object.keys(payload).length &&
    Object.entries(payload).every(([key, value]) => result.payload[key] === value);
}

const applyButtonId = () => singleOperator() ? 'operator-apply' : 'practice-apply';

function offerQuickApply(draft) {
  const direct = singleOperator();
  if (direct && draft.uncertain) {
    const check = node('button', '적용 결과 확인', 'primary');
    check.id = 'operator-receipt';
    check.type = 'button';
    check.onclick = () => {
      if (check.isConnected && preview === draft && singleOperator()) publish(false, true, true);
    };
    $('diff').append(check);
  }
  const label = direct ? (draft.uncertain ? '같은 변경 재시도' : '직접 적용') :
    draft.uncertain ? '같은 즉시 적용 재시도' : '검증용 즉시 적용';
  const button = node('button', label, direct && !draft.uncertain ? 'primary' : '');
  button.type = 'button';
  button.id = applyButtonId();
  button.onclick = () => {
    if (button.isConnected && preview === draft && canQuickApply()) publish(false, true);
  };
  $('diff').append(button);
}

function requestPreview(payload) {
  cancel('targets');
  // DELEGATE submits a range, not the IP selected on the map.
  const delegation = canQuickApply() && payload.action === 'DELEGATE' ?
    {vrf: payload.vrf, cidr: state.cidr, ip: selected.ip} : null;
  $('diff').textContent = '영향을 확인하고 있습니다.';
  api('change', 'changes/preview', null, result => {
    requireData(result.status === 'PREVIEW');
    if (accountMode || practiceMode) {
      // The server echoes a flat payload. Never offer to submit a different draft.
      requireData(matchesDraft(result, payload));
    }
    if (canQuickApply() || payload.force) requireData(typeof result.diff_hash === 'string' && /^[0-9a-f]{64}$/.test(result.diff_hash));
    showChange(result);
    preview = {payload, key: crypto.randomUUID(), hash: result.diff_hash, count: result.affected_count, delegation};
    $('submit-change').hidden = singleOperator() || !session.write_enabled;
    if (canQuickApply()) {
      $('diff').append(node('p', singleOperator() ? '직접 적용을 누르면 별도 승인 없이 원장에 반영됩니다.' :
        '즉시 적용은 합성 원장에만 기록됩니다. 수동으로 검토하려면 아래 승인 요청을 선택하세요.', 'change-next'));
      offerQuickApply(preview);
    }
  }, changeError, payload);
}
$('lookup-form').oninput = clearDiff;
$('lookup-form').onsubmit = event => {
  event.preventDefault();
  lookupChange();
};

// A changed owner can make a previously visible request inaccessible without
// changing the directory revision. Retire both the detail and its list.
function deniedChange(id, error) {
  clearDiff();
  if (lastId === id) lastId = '';
  $('change-id').value = '';
  requestCenter?.invalidate();
  changeError(error);
}

function lookupChange(entry, vrf) {
  if (publishing) return;
  clearDiff();
  inboxActive = Boolean(entry);
  const input = $('change-id').value.trim();
  if (!uuid.test(input)) return changeError(singleOperator() ? '변경 ID 형식을 확인하세요.' : '요청 ID 형식을 확인하세요.');
  const id = input.toLowerCase(); // The receipt always echoes a canonical UUID.
  $('diff').textContent = '요청을 확인하고 있습니다.';
  api('change', 'changes/' + id, null, (result, timing) => {
    requireData(result.change_id === id && result.status !== 'PREVIEW');
    if (entry) {
      requireData(entry.change_id === id && entry.requester === result.requester &&
        entry.ip === result.payload.ip && entry.action === result.payload.action && entry.force === result.payload.force &&
        vrf === result.payload.vrf && ['APPLIED', 'PENDING'].includes(result.status) &&
        (!entry.decision || (entry.decision.audit_id === result.audit_id && entry.decision.approved_at === result.as_of)) &&
        entry.expires_at === result.expires_at && (result.status === 'APPLIED' ||
          (entry.status !== 'APPLIED' && entry.requested_at === result.as_of)));
    }
    review = result;
    showChange(result, timing);
    if (result.status === 'APPLIED' || timing.remaining === '0') requestCenter?.settled(id);
  }, (error, code, status) => {
    if (status === 403 || status === 404) return deniedChange(id, error);
    changeError(error);
  });
}

async function publish(approve, quick = false, lookupOnly = false) {
  if (publishing || !session.write_enabled) return;
  if (approve ? !review || !allowed('approve') || $('approve').hidden : !preview || !allowed('request')) return;
  if (quick ? !canQuickApply() || !$(applyButtonId()) : !approve && $('submit-change').hidden) return;
  if (lookupOnly && (!singleOperator() || !quick || !preview.uncertain)) return;
  const payload = approve ? review.payload : preview.payload;
  if (payload.force && !lookupOnly) {
    const step = approve ? '승인' : quick ? '직접 적용' : '신청';
    if (!window.confirm(`${payload.confirm_target} · 강제 ${actions[payload.action]}\n관측 공백이 있습니다. 미사용과 의존성을 수동 확인한 내용으로 ${step}할까요?`)) return;
  }
  if (approve && !changeReceipt.beginApproval()) return;
  const path = lookupOnly ? 'operator/receipt' : quick ? (singleOperator() ? 'operator/apply' : 'practice/apply') :
    approve ? `changes/${review.change_id}/approve` : 'changes';
  const body = approve ? {diff_hash: review.diff_hash, ...(payload.force ? {force: payload.force} : {})} : payload;
  const delegation = quick && preview.delegation;
  publishing = true;
  // The write now owns its receipt and any same-key recovery, not the ledger.
  poolDraftOwner = null;
  $(applyButtonId())?.remove();
  $('operator-receipt')?.remove();
  $('diff').querySelectorAll('.change-next').forEach(note => note.remove());
  $('usage-guide').hidden = true;
  $('submit-change').hidden = $('approve').hidden = true;
  $('inbox').disabled = $('lookup').disabled = $('change-id').disabled = $('editor').disabled = $('close').disabled = true;
  $('change-error').textContent = '처리 중입니다. 창을 닫지 마세요.';
  let applied = false;
  try {
    await api('publish', path, null, (result, timing) => {
      requireData(approve ? result.status === 'APPLIED' && result.change_id === review.change_id : result.status !== 'PREVIEW');
      if (quick) {
        requireData(matchesDraft(result, body));
        showQuickReceipt(result, timing, preview);
        if (pendingDelegation?.key === preview.key) setDelegationHint();
      } else showChange(result, timing);
      applied = result.status === 'APPLIED' || state.view === 'pools';
      $('change-error').textContent = '';
      $('draft').hidden = true;
      preview = review = null;
    }, (error, code, status) => {
      if (approve && (status === 403 || status === 404)) return deniedChange(review.change_id, error);
      if (approve && status === 409 && code === 'APPROVAL_EXPIRED') {
        showChange(review, {remaining: '0'});
        requestCenter?.settled(review.change_id);
        $('change-error').textContent = error;
        return;
      }
      // A period can expire after preview. Only a definitive first refusal
      // permits editing; a lost reply still needs the original key and body.
      if (accountMode && !approve && body.action === 'RESERVE' && !preview.uncertain &&
          status === 422 && code === 'INVALID_INPUT') {
        clearDiff();
        $('editor').disabled = false;
        $('change-error').textContent = error + ' 예약 시각과 입력 내용을 수정한 뒤 다시 미리보기 하세요.';
        return;
      }
      // The policy check precedes receipt lookup, so it cannot rule out an earlier write.
      if (status === 409 && code === 'POLICY_STALE' && (approve || !preview.uncertain)) {
        clearDiff();
        $('editor').disabled = false;
        $('change-error').textContent = approve ? '권한 정책이 변경됐습니다. 요청을 다시 조회하세요.' :
          '권한 정책이 변경됐습니다. 입력 내용을 확인한 뒤 다시 미리보기 하세요.';
        return;
      }
      if (!approve && payload.force && !preview.uncertain && [403, 404, 409, 422].includes(status)) {
        clearDiff();
        $('editor').disabled = false;
        const force = $(payload.ip ? 'force-return' : 'pool-force');
        if (force) {
          force.checked = false;
          force.dispatchEvent(new Event('change'));
        }
        const guidance = payload.ip ? ' 미사용을 재확인하고 다시 미리보기 하세요.' :
          ' 창을 닫고 대역을 재확인한 뒤 다시 미리보기 하세요.';
        $('change-error').textContent = error + guidance;
        return;
      }
      if (quick) {
        if (!preview.uncertain && [403, 404, 409, 422].includes(status)) {
          clearDiff();
          $('editor').disabled = false;
          $('change-error').textContent = error + ' 권한과 원장을 확인한 후 다시 미리보기 하세요.';
          return;
        }
        preview.uncertain = true;
        if (singleOperator()) {
          $('change-error').textContent = lookupOnly ?
            '영수증을 확인할 수 없습니다. 미적용을 뜻하지 않습니다. 권한과 변경 이력을 확인한 뒤 필요할 때만 같은 변경을 재시도하세요.' :
            '결과를 확인하지 못했습니다. 먼저 적용 결과 확인을 누르세요. 재시도는 같은 내용과 번호를 사용합니다.';
          if (delegation) setDelegationHint({key: preview.key, hash: preview.hash, count: preview.count,
            target: delegation, cidr: body.cidr, department: body.department_code, policy: body.policy_version});
        } else if (delegation) {
          const {key, hash, count} = preview;
          setDelegationHint({key, hash, count, target: delegation, cidr: body.cidr,
            department: body.department_code, policy: body.policy_version});
          $('change-error').textContent = '즉시 적용 결과를 확인하지 못했습니다. 같은 키로 재시도하거나 창을 닫고 ‘위임 결과 확인’을 선택하세요.';
        } else $('change-error').textContent = '즉시 적용 결과를 확인하지 못했습니다. 이력을 확인하거나 같은 키로 재시도하세요.';
        if (status === 503 && code === 'CLOCK_SKEW') $('change-error').prepend(error + ' ');
        offerQuickApply(preview);
        return;
      }
      const message = code === 'POLICY_STALE' ? '권한 정책이 변경되어 이전 요청의 처리 결과를 확인할 수 없습니다.' : error;
      $('change-error').textContent = message + (approve ? ' 요청을 다시 조회하세요.' : ' 같은 키와 내용으로 재시도할 수 있습니다.');
      if (!approve) {
        preview.uncertain = true;
        $('submit-change').textContent = '같은 요청 재시도';
        $('submit-change').hidden = false;
      }
    }, lookupOnly ? null : body, approve ? undefined : preview.key, !approve && (quick || payload.force) ? preview.hash : undefined);
    if (applied && !guidedReview) {
      if (requestCenter) return requestCenter.refresh();
      if (delegation) return reloadDelegation(delegation);
      if (quick && body.ip) return navigate({...noFilter, ip: body.ip}, {appliedIp: body.ip});
      if (state.view === 'pools') save();
      load(quick && state.view === 'pools' ? {appliedPool: body} : undefined);
    }
  } finally {
    publishing = false;
    if (session && selected && !$('editor').disabled && !$('draft').hidden) actionFields();
    // Account expiry retires the document before this request settles.
    if (session) $('inbox').disabled = $('lookup').disabled = $('change-id').disabled = $('close').disabled = false;
    if (session && reconnectAfterPublish) {
      const status = reconnectAfterPublish;
      reconnectAfterPublish = null;
      reconnect(status, 'publish');
    }
  }
}
$('submit-change').onclick = () => publish(false);
$('approve').onclick = () => publish(true);
$('refresh').onclick = () => connect();
if (accountMode) {
  $('refresh').disabled = true;
  import('./identity.js').then(({identify}) => identify(clearSession)).then(current => {
    identity = current;
    actor = current.subject;
    $('refresh').disabled = false;
    connect();
  }).catch(() => {
    if ($('message')) $('message').textContent = '계정을 확인하지 못했습니다. 페이지를 다시 열어 주세요.';
  });
} else if (pilotMode) {
  $('actor').disabled = true;
  document.querySelector('.toolbar').hidden = true;
  import('./pilot.js').then(({startPilot}) => {
    pilot = startPilot({api, connect, reset: clearSession, node, stamp,
      jump: ip => navigate({...initial, ip})});
  }).catch(() => { $('message').textContent = '시험 SSO 화면을 열 수 없습니다. 페이지를 다시 여세요.'; });
} else connect();
