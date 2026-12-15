'use strict';

const $ = selector => document.querySelector(selector);
const prefix = '10.10.10.0/24';
const allocation = {ASSIGNED: '할당', FREE: '미할당', RESERVED: '예약', BLOCKED: '할당 제외'};
const activity = {SEEN: '관측', QUIET: '미관측', UNKNOWN: '판정 불가'};
const notes = {
  SEEN: '최근 30일 안에 관측된 기록입니다. 현재 접속 중이라는 의미는 아닙니다.',
  QUIET: '최근 30일 동안 수집 범위 내에서 관측되지 않았습니다. 미관측만으로 회수하거나 가용으로 분류하지 않습니다.',
  UNKNOWN: '최근 30일의 수집 범위가 불완전해 사용 여부를 판단할 수 없습니다.'
};
const reportTime = new Intl.DateTimeFormat('sv-SE', {
  timeZone: 'Asia/Seoul', dateStyle: 'short', timeStyle: 'medium'
});
const formatTime = iso => iso ? reportTime.format(new Date(iso)) + ' KST' : '기록 없음';
const flagged = row => row.allocation === 'FREE' && row.activity === 'SEEN';
const map = $('#map');
let mode = 'allocation', rows = [], selected = 2, request;

function summary(container, field, labels) {
  const bar = document.createElement('div'), legend = document.createElement('div');
  bar.className = 'bar-chart';
  bar.setAttribute('aria-hidden', 'true');
  legend.className = 'legend';
  for (const [code, label] of Object.entries(labels)) {
    const count = rows.filter(row => row[field] === code).length;
    const segment = document.createElement('span');
    segment.className = code;
    segment.style.flex = String(count);
    bar.append(segment);
    const item = document.createElement('span'), dot = document.createElement('i');
    dot.className = code;
    const value = document.createElement('b');
    value.textContent = count;
    item.append(dot, label + ' ', value);
    legend.append(item);
  }
  container.replaceChildren(bar, legend);
}

function departmentSummary(vrf) {
  $('#scope').textContent = 'VRF ' + vrf + ' · ' + prefix;
  const groups = new Map();
  rows.forEach((row, index) => {
    const name = row.department ?? '미지정';
    if (!groups.has(name)) groups.set(name, {first: index, items: []});
    groups.get(name).items.push(row);
  });

  function tableRow(name, items, first) {
    const tr = document.createElement('tr'), th = document.createElement('th');
    th.scope = 'row';
    if (first !== undefined) {
      const button = document.createElement('button');
      button.textContent = name;
      button.setAttribute('aria-label', name + ' 첫 주소 ' + rows[first].ip + '로 이동');
      button.addEventListener('click', () => select(first, true));
      th.append(button);
    } else th.textContent = name;
    tr.append(th);
    const totals = {ASSIGNED: 0, RESERVED: 0, BLOCKED: 0, FREE: 0, SEEN: 0, QUIET: 0, UNKNOWN: 0};
    let alerts = 0;
    for (const row of items) {
      totals[row.allocation]++;
      totals[row.activity]++;
      if (flagged(row)) alerts++;
    }
    for (const count of [items.length, ...Object.values(totals), alerts]) {
      tr.insertCell().textContent = count;
    }
    if (alerts) tr.lastElementChild.className = 'nonzero';
    return tr;
  }

  const sorted = [...groups].sort((a, b) => b[1].items.length - a[1].items.length);
  $('#departments').replaceChildren(...sorted.map(([name, group]) =>
    tableRow(name, group.items, group.first)));
  $('#department-total').replaceChildren(tableRow('합계', rows));
}

function setMode(field) {
  mode = field;
  for (const id of ['allocation', 'activity']) {
    $('#' + id).setAttribute('aria-pressed', String(field === id));
  }
  rows.forEach((row, i) => { map.children[i].className = row[field]; });
}

function select(index, focus = false) {
  $('#search-error').hidden = true;
  for (const i of [selected, index]) {
    map.children[i].tabIndex = i === index ? 0 : -1;
    map.children[i].setAttribute('aria-pressed', String(i === index));
  }
  selected = index;
  const row = rows[index];
  $('#vrf-name').textContent = 'VRF ' + row.vrf;
  $('#ip').textContent = row.ip;
  $('#allocation-tag').className = row.allocation;
  $('#allocation-tag').textContent = allocation[row.allocation];
  $('#activity-tag').className = row.activity;
  $('#activity-tag').textContent = activity[row.activity];
  $('#warning').hidden = !flagged(row);
  $('#department').textContent = row.department ?? '미지정';
  $('#origin').textContent = row.owner_origin === 'override' ? '개별 지정'
    : row.owner_origin ? row.owner_origin + ' 상속' : '미지정';
  $('#purpose').textContent = row.purpose ?? '미등록';
  $('#seen').textContent = formatTime(row.last_seen);
  $('#source').textContent = row.source ?? '기록 없음';
  $('#note').textContent = notes[row.activity];
  $('#mobile-detail span').textContent = row.ip + ' · ' + (row.department ?? '미지정');
  if (focus) map.children[index].focus();
}

function render(snapshot, vrf) {
  const valid = snapshot.vrf === vrf && snapshot.prefix === prefix &&
    Number.isFinite(Date.parse(snapshot.as_of)) &&
    Array.isArray(snapshot.items) && snapshot.items.length === 256 &&
    snapshot.items.every((row, i) => row.vrf === vrf && row.ip === '10.10.10.' + i &&
      Object.hasOwn(allocation, row.allocation) && Object.hasOwn(activity, row.activity) &&
      (row.last_seen === null || Number.isFinite(Date.parse(row.last_seen))));
  if (!valid) throw Error('Invalid response');
  $('#as-of').textContent = formatTime(snapshot.as_of) + ' 기준';
  rows = snapshot.items;
  summary($('#alloc'), 'allocation', allocation);
  summary($('#active'), 'activity', activity);
  departmentSummary(vrf);
  const count = rows.filter(flagged).length;
  $('#total').textContent = count + '개';
  $('#next').hidden = !count;
  const buttons = rows.map((row, i) => {
    const button = document.createElement('button');
    button.textContent = i;
    button.title = [row.ip, allocation[row.allocation], activity[row.activity],
      row.department ?? '부서 미지정'].join(' · ');
    button.setAttribute('aria-label', button.title);
    button.tabIndex = -1;
    button.setAttribute('aria-pressed', 'false');
    if (flagged(row)) button.dataset.flag = 'true';
    button.addEventListener('click', () => select(i));
    return button;
  });
  map.replaceChildren(...buttons);
  setMode(mode);
  select(selected);
}

async function load() {
  request?.abort();
  const token = request = new AbortController();
  const vrf = $('#vrf').value;
  $('#as-of').textContent = '';
  $('#result').hidden = true;
  $('#message').hidden = false;
  $('#message').textContent = '주소를 불러오고 있습니다.';
  $('#find').reset();
  try {
    const query = new URLSearchParams({vrf, prefix});
    const response = await fetch('/api/v1/map?' + query, {cache: 'no-store', signal: token.signal});
    if (!response.ok) throw Error('Map request failed');
    const snapshot = await response.json();
    if (token !== request) return;
    render(snapshot, vrf);
    $('#result').hidden = false;
    $('#message').hidden = true;
  } catch {
    if (token === request) $('#message').textContent = '주소 데이터를 확인할 수 없습니다. 서버를 확인하고 새로고침하세요.';
  }
}

$('#vrf').addEventListener('change', load);
$('#refresh').addEventListener('click', load);
$('#allocation').addEventListener('click', () => setMode('allocation'));
$('#activity').addEventListener('click', () => setMode('activity'));
$('#next').addEventListener('click', () => {
  const i = rows.findIndex((row, index) => index > selected && flagged(row));
  select(i < 0 ? rows.findIndex(flagged) : i, true);
});
$('#find').addEventListener('submit', event => {
  event.preventDefault();
  const query = $('#find input').value.trim();
  const index = rows.findIndex((row, i) => query === row.ip || query === String(i));
  if (index < 0) {
    $('#search-error').textContent = '10.10.10.0부터 10.10.10.255까지의 IP 또는 0~255를 입력하세요.';
    $('#search-error').hidden = false;
  } else select(index, true);
});
map.addEventListener('keydown', event => {
  const delta = {ArrowLeft: -1, ArrowRight: 1, ArrowDown: 16, ArrowUp: -16};
  if (!Object.hasOwn(delta, event.key)) return;
  event.preventDefault();
  const next = selected + delta[event.key];
  if (next >= 0 && next < rows.length) select(next, true);
});
$('#mobile-detail').addEventListener('click', () => {
  $('#details').focus();
  $('#details').scrollIntoView();
});
$('#back').addEventListener('click', () => select(selected, true));
load();
