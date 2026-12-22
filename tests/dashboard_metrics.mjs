import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {test} from 'node:test';

const source = await readFile(new URL('../portal/metrics.js', import.meta.url));
const {dashboardModel, candidateRuns, verificationModel, ledgerPairModel, ledgerTimelineModel, timelineWindow, timelineZoom,
  zoomByType, changeCombinations, evidenceWindow, evidenceChanges} =
  await import(`data:text/javascript;base64,${source.toString('base64')}`);
const cidr = '10.10.0.0/16', block = '10.10.10.0/24';
const bucket = (key, allocation = 'FREE', activity = 'QUIET', count = 3) => ({key, allocation, activity, count});
const sample = {
  vrf: 'core', cidr, as_of: '2026-10-10T08:00:00Z', generation: 2, lag_seconds: 3.5, total: 4,
  blocks: [bucket(block), bucket(block, 'ASSIGNED', 'UNKNOWN', 1)],
  departments: [bucket(null), bucket('DEV', 'ASSIGNED', 'UNKNOWN', 1)],
  department_names: [{code: 'DEV', name: '개발팀'}], spans: [{block, longest: 2}],
};
const read = extra => dashboardModel({...sample, ...extra}, 'core', cidr);

test('publication comparison binds the exact generation, address range and history, without adding overlaps', () => {
  const target = {vrf: 'core', cidr: '10.10.10.128/25', generation: 7, as_of: '2026-10-10T08:00:00.000001Z'};
  const issue = {ip: '10.10.10.128', reason: 'CHANGED', ledger_status: 'COMPLETE',
    published_memberships: 1, changed_fields: ['allocation', 'activity']};
  const gap = {ip: '10.10.10.255', reason: 'DUPLICATE', ledger_status: 'INCOMPLETE',
    published_memberships: 2, changed_fields: []};
  const inspect = extra => verificationModel({...target, matched_count: 126, difference_count: 2,
    history_incomplete_count: 1, details: [issue, gap], ...extra}, target);
  assert.equal(inspect({}).overlap, 1);
  assert.throws(() => verificationModel({...target, matched_count: 0, difference_count: 0,
    history_incomplete_count: 0, details: []}, target, 1));
  for (const extra of [{generation: 8}, {vrf: 'lab'}, {cidr: block}, {as_of: '2026-10-10T08:00:00.000002Z'},
    {matched_count: 127}, {difference_count: 1}, {history_incomplete_count: 0}, {extra: 'hidden'},
    {details: [gap, issue]}, {details: [issue, issue]}, {details: new Array(257).fill(issue)}]) {
    assert.throws(() => inspect(extra));
  }
  for (const extra of [{ip: '10.10.10.127'}, {ip: '10.10.11.128'}, {ip: '10.10.10.0128'}, {reason: 'other'},
    {ledger_status: 'ABSENT'}, {published_memberships: 2}, {changed_fields: []}, {changed_fields: ['unknown']},
    {changed_fields: ['activity', 'activity']}, {department_code: 'private'}]) {
    assert.throws(() => inspect({details: [{...issue, ...extra}, gap]}));
  }
});

test('recheck compares IPs, not totals, and only an explicit match resolves an old difference', () => {
  const target = {vrf: 'core', cidr: block, generation: 7, as_of: sample.as_of};
  const ip = n => `10.10.10.${n}`;
  const missing = n => ({ip: ip(n), reason: 'MISSING', ledger_status: 'COMPLETE', published_memberships: 0, changed_fields: []});
  const gap = n => ({...missing(n), reason: 'HISTORY_INCOMPLETE', ledger_status: 'INCOMPLETE'});
  const first = verificationModel({...target, matched_count: 1, difference_count: 4, history_incomplete_count: 1,
    details: [missing(0), gap(2), missing(3), missing(10), missing(255)]}, target);
  assert.equal(first.changes, undefined);
  assert.deepEqual([...first.baseline.issues], [0, 3, 10, 255].map(n => [ip(n), 'MISSING']));
  const second = {...target, matched_count: 1, difference_count: 4, history_incomplete_count: 2,
    details: [{...gap(2), reason: 'UNEXPECTED', published_memberships: 1}, gap(3), missing(9),
      {...missing(10), reason: 'DUPLICATE', published_memberships: 2}, missing(100)], matched_ips: [ip(0)]};
  const current = verificationModel(second, target, 4, first.baseline);
  assert.deepEqual(current.changes, {
    added: [2, 9, 100].map(n => ({ip: ip(n), after: n === 2 ? 'UNEXPECTED' : 'MISSING'})),
    persistent: [{ip: ip(10), before: 'MISSING', after: 'DUPLICATE'}],
    resolved: [{ip: ip(0), before: 'MISSING', after: 'MATCH'}],
    excluded: [{ip: ip(3), before: 'MISSING', after: 'HISTORY_INCOMPLETE'},
      {ip: ip(255), before: 'MISSING', after: 'ABSENT'}],
  });
  const again = verificationModel(second, target, 4, current.baseline);
  assert.deepEqual(again.changes.persistent.map(row => row.ip), [2, 9, 10, 100].map(ip));
  assert.deepEqual(again.changes.excluded, []);
  assert.throws(() => verificationModel(second, target, 4, {...first.baseline, vrf: 'lab'}));
  assert.throws(() => verificationModel(second, target, 4, {...first.baseline, cidr: ip(0) + '/32'}));
});

test('recheck rejects missing, overlapping, out-of-scope or malformed match evidence before rendering', () => {
  const target = {vrf: 'core', cidr: '10.10.10.128/25', generation: 7, as_of: sample.as_of};
  const ip = n => `10.10.10.${n}`;
  const item = {ip: ip(129), reason: 'MISSING', ledger_status: 'COMPLETE', published_memberships: 0, changed_fields: []};
  const raw = {...target, matched_count: 2, difference_count: 1, history_incomplete_count: 0, details: [item]};
  const clear = verificationModel({...raw, difference_count: 0, details: []}, target);
  const changed = verificationModel(raw, target, 2, clear.baseline);
  assert.equal(changed.changes.added.length, 1);
  const read = extra => verificationModel({...raw, ...extra}, target, 2, changed.baseline);
  const valid = {matched_ips: [ip(128), ip(255)]};
  assert.equal(read(valid).changes.persistent.length, 1);
  assert.throws(() => verificationModel({...raw, ...valid}, target));
  assert.throws(() => read({}));
  for (const matches of [null, {}, [], [ip(128)], [ip(129), ip(255)], [ip(128), ip(128)], [ip(255), ip(128)],
    [ip(127), ip(255)], [ip(128), ip(256)], [ip('0128'), ip(255)], [ip(128), '10.10.11.255'], [ip(128), 255]]) {
    assert.throws(() => read({matched_ips: matches}));
  }
});

test('persistent checks use the latest reason once per IP and count overlapping fields separately', () => {
  const target = {vrf: 'core', cidr: block, generation: 7, as_of: sample.as_of};
  const issue = (n, reason = 'MISSING', ledger_status = 'COMPLETE', published_memberships = 0, changed_fields = []) =>
    ({ip: `10.10.10.${n}`, reason, ledger_status, published_memberships, changed_fields});
  const first = verificationModel({...target, matched_count: 0, difference_count: 8, history_incomplete_count: 0,
    details: [2, 3, 5, 7, 9, 10, 11, 255].map(n => issue(n))}, target);
  assert.equal(first.triage, undefined);
  const data = {...target, matched_ips: ['10.10.10.11'], matched_count: 1, difference_count: 8,
    history_incomplete_count: 3, details: [issue(0, 'DUPLICATE', 'COMPLETE', 2), issue(2),
      issue(3, 'CHANGED', 'COMPLETE', 1, ['allocation', 'activity']), issue(5, 'UNEXPECTED', 'INCOMPLETE', 1),
      issue(7, 'HISTORY_INCOMPLETE', 'INCOMPLETE'), issue(9, 'DUPLICATE', 'ABSENT', 3),
      issue(10, 'DUPLICATE', 'INCOMPLETE', 2), issue(12, 'CHANGED', 'COMPLETE', 1, ['department_code']),
      issue(255, 'CHANGED', 'COMPLETE', 1, ['activity'])]};
  const model = verificationModel(data, target, 12, first.baseline);
  const {groups, fields, switched, rows} = model.triage;
  const hosts = items => items.map(row => Number(row.ip.split('.').at(-1)));
  assert.deepEqual(hosts(rows), [2, 3, 5, 9, 10, 255]);
  assert.deepEqual([...groups].map(([key, items]) => [key, hosts(items)]), [
    ['DUPLICATE', [9, 10]], ['UNEXPECTED', [5]], ['MISSING', [2]], ['CHANGED', [3, 255]],
  ]);
  assert.deepEqual([...fields].map(([key, items]) => [key, hosts(items)]), [['allocation', [3]], ['activity', [3, 255]]]);
  assert.equal(switched, 5);
  assert.equal(verificationModel(data, target, 12, model.baseline).triage.switched, 0);
  const empty = {...target, matched_count: 0, difference_count: 0, history_incomplete_count: 0, details: []};
  assert.equal(verificationModel({...empty, matched_ips: []}, target, 0, first.baseline).triage, undefined);
  assert.equal(verificationModel({...empty, difference_count: 1, details: [issue(1)], matched_ips: []},
    target, 0, first.baseline).triage, undefined);
});

test('ledger comparison requires both closed states for the same IP, generation and exact instant', () => {
  const target = {vrf: 'core', ip: '10.10.10.255', generation: 7, published_at: '2026-12-01T00:00:00.000001Z'};
  const old = {managing_department_code: 'OPS', using_department_code: null, department_code: 'OPS',
    allocation: 'FREE', activity: 'UNKNOWN'};
  const current = {...old, allocation: 'ASSIGNED', using_department_code: 'DEV', department_code: 'DEV', activity: 'QUIET'};
  const data = {...target, as_of: '2026-12-01T00:00:00.000002Z', at_publication: old, current};
  const inspect = extra => ledgerPairModel({...data, ...extra}, target);
  assert.deepEqual(inspect({}).map(r => [r.key, r.changed]), [
    ['managing_department_code', false], ['using_department_code', true], ['department_code', true],
    ['allocation', true], ['activity', true],
  ]);
  assert.equal(inspect({current: old}).some(row => row.changed), false);
  assert.equal(inspect({as_of: '2026-12-01T00:00:01Z', current: {...old, department_code: null}})[2].after, null);
  for (const extra of [{generation: 6}, {ip: '10.10.10.254'}, {vrf: 'lab'}, {published_at: data.as_of}, {extra: 0},
    {as_of: '2026-12-01T00:00:00Z'}, {as_of: target.published_at}, {as_of: '2026-12-01T00:00:00.0000021Z'},
    {as_of: '2026-12-01'}, {current: null}, {at_publication: []}]) assert.throws(() => inspect(extra));
  for (const extra of [{activity: 'OTHER'}, {activity: ['QUIET']}, {allocation: 'OTHER'}, {department_code: 1},
    {managing_department_code: 'x'.repeat(129)}, {department_code: ''}, {using_department_code: 'wrong'},
    {purpose: 'private'}, {department_code: 'bad\n'}]) {
    for (const key of ['at_publication', 'current']) assert.throws(() => inspect({[key]: {...data[key], ...extra}}));
  }
});

test('ledger timeline counts effective changes including reversion and the last microsecond', () => {
  const target = {vrf: 'core', ip: '10.10.10.2', generation: 7, published_at: '2026-12-01T00:00:00Z'};
  const old = {managing_department_code: 'OPS', using_department_code: null, department_code: 'OPS',
    allocation: 'FREE', activity: 'UNKNOWN'};
  const assigned = {...old, using_department_code: 'OPS', allocation: 'ASSIGNED'};
  const tick = n => `2026-12-01T00:00:00.${String(n).padStart(6, '0')}Z`;
  const data = {...target, as_of: tick(2), at_publication: old, current: old};
  const inspect = (timeline, extra) => ledgerTimelineModel({...data, timeline, ...extra}, target);
  const read = (changes, extra) => inspect({status: 'COMPLETE', changes}, extra);
  const a = {at: tick(1), values: assigned}, b = {at: tick(2), values: old};
  assert.deepEqual(read([a, b]).changes, [
    {at: tick(1), fields: [{key: 'using_department_code', before: null, after: 'OPS'},
      {key: 'allocation', before: 'FREE', after: 'ASSIGNED'}]},
    {at: tick(2), fields: [{key: 'using_department_code', before: 'OPS', after: null},
      {key: 'allocation', before: 'ASSIGNED', after: 'FREE'}]},
  ]);
  assert.equal(read([a, b]).rows.filter(row => row.changed).length, 0);
  assert.deepEqual(read([], {as_of: tick(0)}).changes, []);
  assert.throws(() => read([], {current: assigned}));
  assert.throws(() => read([a, b], {generation: 8}));
  assert.throws(() => read([a, b], {ip: '10.10.10.3'}));
  for (const changes of [null, {}, [null], [a], [b], [a, a, b], [b, a], [a, {...b, at: tick(1)}],
    [a, {...b, at: tick(3)}], [{...a, at: tick(0)}, b], [{...a, at: '2026-12-01T00:00:00.0000001Z'}, b],
    [{...a, extra: 1}, b], [{...a, values: {...assigned, purpose: 'private'}}, b],
    [{...a, values: {...assigned, using_department_code: null}}, b]]) assert.throws(() => read(changes));
  const many = Array.from({length: 500}, (_, i) => ({at: tick(i + 1), values: i % 2 ? old : assigned}));
  const max = read(many.slice(1), {at_publication: assigned, as_of: tick(500)});
  assert.equal(max.changes.length, 499);
  for (const key of ['all', 'multiple', 'using_department_code', 'allocation']) {
    assert.deepEqual(max.types.get(key), max.changes);
  }
  assert.deepEqual(max.types.get('activity'), []);
  assert.ok([...max.destinations.values()].every(events => events.length === 0));
  assert.throws(() => read(many, {as_of: tick(500)}));
  for (const timeline of [null, undefined, {}, {status: 'OTHER'}, {status: 'COMPLETE'},
    {status: 'HISTORY_INCOMPLETE', changes: []}, {status: 'COMPLETE', changes: [], extra: true},
    {status: 'RANGE_TOO_LONG'}]) assert.throws(() => inspect(timeline));
  for (const status of ['HISTORY_INCOMPLETE', 'RANGE_TOO_DENSE']) {
    const unknown = inspect({status}, {as_of: tick(500)});
    assert.equal(unknown.changes, null);
    assert.equal(unknown.types, undefined);
    assert.equal(unknown.destinations, undefined);
    assert.equal(unknown.period, undefined);
  }
  const limit = '2027-12-02T00:00:00Z', over = '2027-12-02T00:00:00.000001Z';
  assert.deepEqual(read([], {as_of: limit}).changes, []);
  assert.throws(() => read([], {as_of: over}));
  assert.equal(inspect({status: 'RANGE_TOO_LONG'}, {as_of: over}).changes, null);
});

test('timeline filters count instants, preserve simultaneous fields and use the true predecessor', () => {
  const target = {vrf: 'core', ip: '10.10.10.2', generation: 7, published_at: '2026-12-01T00:00:00Z'};
  const old = {managing_department_code: 'OPS', using_department_code: null, department_code: 'OPS',
    allocation: 'FREE', activity: 'UNKNOWN'};
  const first = {...old, activity: 'SEEN'};
  const second = {...first, managing_department_code: 'LAB'};
  const third = {...second, department_code: 'DEV', using_department_code: 'DEV', allocation: 'ASSIGNED', activity: 'QUIET'};
  const fourth = {...third, activity: 'SEEN'};
  const items = [first, second, third, fourth, old].map((values, i) =>
    ({at: `2026-12-01T00:00:00.00000${i + 1}Z`, values}));
  const inspect = changes => ledgerTimelineModel({...target, as_of: items.at(-1).at, at_publication: old,
    current: old, timeline: {status: 'COMPLETE', changes}}, target);
  const {changes, types, destinations, rows} = inspect(items);
  assert.ok(rows.every(row => !row.changed));
  assert.equal(types.get('all'), changes);
  const indices = groups => Object.fromEntries(Array.from(groups, ([key, events]) =>
    [key, events.map(event => changes.indexOf(event))]));
  assert.deepEqual(indices(types), {all: [0, 1, 2, 3, 4], multiple: [2, 4], managing_department_code: [1, 4],
    using_department_code: [2, 4], department_code: [2, 4], allocation: [2, 4], activity: [0, 2, 3, 4]});
  assert.deepEqual(indices(destinations), {SEEN: [0, 3], QUIET: [2], UNKNOWN: [4]});
  assert.deepEqual(destinations.get('SEEN')[1].fields, [{key: 'activity', before: 'QUIET', after: 'SEEN'}]);
  assert.equal(types.get('allocation')[1].fields.length, 5);
  const empty = inspect([]);
  assert.ok([...empty.types.values(), ...empty.destinations.values()].every(events => !events.length));
  assert.throws(() => inspect([...items, items.at(-1)]));
});

test('timeline window uses KST calendar dates and inclusive microseconds without changing the source', () => {
  const events = ['2024-02-28T14:59:59.999999Z', '2024-02-28T15:00:00Z', '2024-02-28T15:00:00.000001Z',
    '2024-02-29T14:59:59.999999Z', '2024-02-29T15:00:00.000000Z'].map(at => ({at}));
  const read = (start, end) => timelineWindow(events, start, end).events.map(e => events.indexOf(e));
  const day = '2024-02-29', midnight = `${day} 00:00:00`;
  assert.deepEqual(read('', ''), [0, 1, 2, 3, 4]);
  assert.deepEqual(read(day, day), [1, 2, 3]);
  assert.deepEqual(read('', midnight), [0, 1]);
  assert.deepEqual(read(`${midnight}.000000 KST`, `${midnight}.0`), [1]);
  assert.deepEqual(read(`${midnight}.000001`, ''), [2, 3, 4]);
  assert.deepEqual(read(`${midnight}.000002`, `${day} 23:59:59.999998`), []);
  assert.deepEqual(read('2024-03-01', '2024-03-01'), [4]);
  assert.deepEqual(timelineWindow([], day, day), {events: []});
  const original = Object.freeze(Array.from({length: 499}, (_, i) => Object.freeze({
    at: `2026-12-31T15:00:00.${String(i + 1).padStart(6, '0')}Z`, fields: [{before: i, after: i + 1}]})));
  const subset = original.filter((_, i) => i % 2 === 0);
  const {events: filtered} = timelineWindow(subset, '2027-01-01 00:00:00.000480', '2027-01-01 00:00:00.000499');
  assert.equal(filtered.length, 10);
  assert.equal(filtered[0], original[480]);
  assert.equal(filtered[9], original[498]);
});

test('timeline trend retains idle time, original first events, and simultaneous changes on the filtered axis', () => {
  const tick = n => `2026-12-31T15:00:00.${String(n).padStart(6, '0')}Z`;
  const local = n => `2027-01-01 00:00:00.${String(n).padStart(6, '0')}`;
  const target = {vrf: 'core', ip: '10.10.10.2', generation: 7, published_at: tick(0)};
  const base = {managing_department_code: 'A', using_department_code: null, department_code: 'A',
    allocation: 'FREE', activity: 'UNKNOWN'};
  const changes = [3, 4, 7, 8, 10, 13].map((n, i) => ({at: tick(n), values: {...base,
    managing_department_code: String(n), activity: i % 2 ? 'UNKNOWN' : 'SEEN'}}));
  const model = ledgerTimelineModel({...target, as_of: tick(13), at_publication: base, current: changes.at(-1).values,
    timeline: {status: 'COMPLETE', changes}}, target);
  const read = (from = '', to = '', rows = model.changes) => timelineWindow(rows, from, to, model.period);
  const {bins, events} = read('2026-12-31', '2027-01-01', model.types.get('multiple'));
  assert.equal(events.length, changes.length);
  assert.deepEqual(bins.map(b => [b.from, b.to]), [[1,2],[3,4],[5,6],[7,8],[9,10],[11,13]].map(pair => pair.map(tick)));
  assert.deepEqual(bins.map(b => b.count), [0, 2, 0, 2, 1, 1]);
  assert.equal(bins[0].first, undefined);
  assert.equal(bins[1].first, model.changes[0]);
  assert.equal(bins[3].first, model.changes[2]);
  assert.equal(bins[5].first, model.changes.at(-1));
  assert.deepEqual(read('', '', model.destinations.get('UNKNOWN')).bins.map(b => b.count), [0, 1, 0, 1, 0, 1]);
  assert.deepEqual(read(local(6), local(8)).bins.map(b => b.count), [0, 1, 1]);
  assert.deepEqual(read(local(7), local(7)).bins, [{from: tick(7), to: tick(7), count: 1, first: model.changes[2]}]);
  assert.equal(read(local(10)).bins.at(-1).to, tick(13));
  assert.equal(read('', local(7)).bins[0].from, tick(1));
  assert.deepEqual(read(local(5), local(6)), {events: [], bins: []});
  assert.deepEqual(read('2027-01-02'), {events: [], bins: []});
  assert.deepEqual(read(local(7), local(6)), {error: 'order'});
});

test('timeline trend partitions subsecond boundaries before the epoch and the full 499-event budget', () => {
  const events = ['1969-12-31T23:59:59.999999Z','1970-01-01T00:00:00Z','1970-01-01T00:00:00.000001Z'].map(at => ({at}));
  const axis = {published_at: '1969-12-31T23:59:59.999998Z', as_of: events[2].at};
  const {bins} = timelineWindow(events, '', '', axis);
  assert.deepEqual(bins.map(b => b.from), [events[0].at, '1970-01-01T00:00:00.000000Z', events[2].at]);
  assert.equal(bins[1].first, events[1]);
  const max = Array.from({length: 499}, (_, i) => ({at: `2026-01-01T00:00:00.${String(i+1).padStart(6,'0')}Z`}));
  const period = {published_at: '2026-01-01T00:00:00Z', as_of: max.at(-1).at};
  const dense = timelineWindow(max, '', '', period).bins;
  assert.deepEqual(dense.map(b => b.count), [83,83,83,83,83,84]);
  assert.equal(dense.at(-1).first, max[415]);
  const year = timelineWindow(max, '', '', {...period, as_of: '2027-01-02T00:00:00Z'}).bins;
  assert.deepEqual(year.map(b => b.count), [499,0,0,0,0,0]);
  assert.equal(year.at(-1).to, '2027-01-02T00:00:00.000000Z');
});

test('zoom uses the selected original bounds and counts whole filtered changes, not adjacent visible values', () => {
  const tick = n => `2026-01-01T00:00:00.${String(n).padStart(6, '0')}Z`;
  const target = {vrf: 'core', ip: '10.10.10.2', generation: 7, published_at: tick(0)};
  const old = {managing_department_code: 'A', using_department_code: null, department_code: 'A',
    allocation: 'FREE', activity: 'UNKNOWN'};
  const first = {...old, activity: 'SEEN'};
  const other = {...old, managing_department_code: 'B'};
  const last = {...other, activity: 'SEEN', using_department_code: 'C', department_code: 'C', allocation: 'ASSIGNED'};
  const changes = [first, other, last].map((values, i) => ({at: tick([13, 15, 18][i]), values}));
  const model = ledgerTimelineModel({...target, as_of: tick(60), at_publication: old, current: last,
    timeline: {status: 'COMPLETE', changes}}, target);
  const view = timelineWindow(model.destinations.get('SEEN'), '', '', model.period);
  const zoom = timelineZoom(view, 1);
  assert.equal(zoom.events[0], model.changes[0]);
  assert.equal(zoom.events[1], model.changes[2]);
  assert.equal(zoom.events.length, 2);
  assert.deepEqual(zoom.counts, {multiple: 1, managing_department_code: 0, using_department_code: 1,
    department_code: 1, allocation: 1, activity: 2});
  assert.deepEqual(zoom.bins.map(b => b.count), [0, 1, 0, 0, 1, 0]);
  assert.equal(zoom.bins[0].from, tick(11));
  assert.equal(zoom.bins.at(-1).to, tick(20));
  assert.equal(zoom.bins[4].first, model.changes[2]);
  assert.equal(view.bins[1].count, 2);
  for (const bad of [0, -1, 6, 1.5, '1', null]) assert.equal(timelineZoom(view, bad), null);
  const instant = timelineWindow(model.changes, '2026-01-01 09:00:00.000015', '2026-01-01 09:00:00.000015', model.period);
  assert.deepEqual(timelineZoom(instant, 0).bins, instant.bins);
});

test('zoom preserves a 499-change burst across page boundaries and partitions the last bin inclusively', () => {
  const tick = n => `2026-01-01T00:00:00.${String(n).padStart(6, '0')}Z`;
  const events = Array.from({length: 499}, (_, i) => ({at: tick(i + 1), fields: [{key: 'activity'}]}));
  const window = end => timelineWindow(events, '', '', {published_at: tick(0), as_of: tick(end)});
  const burst = timelineZoom(window(3000), 0);
  assert.equal(burst.counts.activity, 499);
  assert.equal(burst.events.at(-1), events.at(-1));
  const last = timelineZoom(window(499), 5);
  assert.deepEqual(last.bins.map(b => b.count), [14, 14, 14, 14, 14, 14]);
  assert.equal(last.events[0], events[415]);
  assert.equal(last.events[83], events[498]);
  assert.equal(last.bins.at(-1).to, tick(499));
  assert.equal(last.counts.activity, 84);
  assert.equal(last.counts.multiple, 0);
});

test('zoom type selection preserves the full sub-axis, actual predecessors and original distribution', () => {
  const at = i => `2026-12-17T15:00:00.${String(i).padStart(6, '0')}Z`;
  const target = {vrf: 'core', ip: '10.10.10.2', generation: 3, published_at: at(0)};
  const base = {managing_department_code: 'OPS', using_department_code: null, department_code: 'OPS',
    allocation: 'FREE', activity: 'UNKNOWN'};
  const seen = {...base, activity: 'SEEN'};
  const moved = {...base, managing_department_code: 'LAB'};
  const assigned = {...moved, activity: 'SEEN', allocation: 'ASSIGNED', using_department_code: 'OPS'};
  const changes = [seen, moved, assigned, moved, seen].map((values, i) => ({at: at(11 + i * 2), values}));
  const model = ledgerTimelineModel({...target, as_of: at(60), at_publication: base, current: seen,
    timeline: {status: 'COMPLETE', changes}}, target);
  const view = timelineWindow(model.destinations.get('SEEN'), '2026-12-18', '2026-12-18', model.period);
  const zoom = timelineZoom(view, 1);
  const before = structuredClone(zoom);
  const selected = zoomByType(zoom, 'allocation');
  assert.equal(selected.filter, 'allocation');
  assert.equal(selected.zoomTotal, 3);
  assert.equal(selected.events.length, 1);
  assert.equal(selected.events[0], model.changes[2]);
  assert.deepEqual(selected.events[0].fields.map(f => [f.key, f.before]),
    [['using_department_code', null], ['allocation', 'FREE'], ['activity', 'UNKNOWN']]);
  assert.deepEqual(selected.bins.map(b => [b.from, b.to]), zoom.bins.map(b => [b.from, b.to]));
  assert.deepEqual(selected.bins.map(b => b.count), [0, 0, 1, 0, 0, 0]);
  assert.equal(selected.bins[2].first, model.changes[2]);
  assert.deepEqual(selected.counts, before.counts);
  assert.deepEqual(zoomByType(zoom, 'multiple').events, [model.changes[2], model.changes[4]]);
  assert.deepEqual(zoomByType(zoom, 'managing_department_code').events, [model.changes[4]]);
  assert.deepEqual(zoomByType(zoom, 'activity').events, zoom.events);
  for (const key of ['department_code', 'all', '', '__proto__', 'toString', null, ['activity']]) {
    assert.equal(zoomByType(zoom, key), null);
  }
  assert.deepEqual(zoom, before);
});

test('zoom type selection can isolate the last of 499 events without discarding empty time', () => {
  const tick = n => `2026-01-01T00:00:00.${String(n).padStart(6, '0')}Z`;
  const events = Array.from({length: 499}, (_, i) => ({at: tick(i + 1), fields: [{key: 'activity'}]}));
  events.at(-1).fields.push({key: 'department_code'});
  const zoom = timelineZoom(timelineWindow(events, '', '', {published_at: tick(0), as_of: tick(3000)}), 0);
  const selected = zoomByType(zoom, 'multiple');
  assert.deepEqual(selected.bins.map(b => b.count), [0, 0, 0, 0, 0, 1]);
  assert.equal(selected.bins.at(-1).first, events.at(-1));
  assert.equal(selected.bins.at(-1).to, tick(500));
  assert.equal(zoomByType(zoom, 'activity').events.length, 499);
  assert.equal(zoomByType(zoom, 'department_code').events[0], events.at(-1));
});

test('exact combinations keep reversions, supersets and ties distinct after zoom and field selection', () => {
  const tick = n => `2026-01-01T00:00:00.${String(n).padStart(6, '0')}Z`;
  const target = {vrf: 'core', ip: '10.10.10.2', generation: 3, published_at: tick(0)};
  const base = {managing_department_code: 'OPS', using_department_code: null, department_code: 'OPS',
    allocation: 'FREE', activity: 'UNKNOWN'};
  const seen = {...base, managing_department_code: 'LAB', activity: 'SEEN'};
  const blocked = {...base, allocation: 'BLOCKED'};
  const held = {...base, allocation: 'RESERVED', activity: 'QUIET'};
  const states = [seen, blocked, seen, base, held, base, blocked, seen];
  const changes = states.map((values, i) => ({at: tick(i + 1), values}));
  const model = ledgerTimelineModel({...target, as_of: tick(42), at_publication: base, current: seen,
    timeline: {status: 'COMPLETE', changes}}, target);
  const zoom = timelineZoom(timelineWindow(model.changes, '', '', model.period), 0);
  const before = structuredClone(zoom);
  const {total, groups} = changeCombinations(zoom.events);
  assert.equal(total, 6);
  assert.deepEqual(groups.map(g => g.keys), [
    ['managing_department_code', 'activity'], ['managing_department_code', 'allocation', 'activity'],
    ['allocation', 'activity']]);
  assert.deepEqual(groups.map(g => g.events.map(e => model.changes.indexOf(e))), [[0, 3], [1, 2], [4, 5]]);
  const filtered = changeCombinations(zoomByType(zoom, 'allocation').events);
  assert.equal(filtered.total, 4);
  assert.deepEqual(filtered.groups, groups.slice(1));
  assert.equal(filtered.groups[0].events[1].fields[1].before, 'BLOCKED');
  assert.deepEqual(changeCombinations([zoom.events.at(-1)]), {total: 0, groups: []});
  assert.deepEqual(changeCombinations([]), {total: 0, groups: []});
  assert.deepEqual(zoom, before);
});

test('exact combinations partition all 499 changes across the five-field key space by frequency', () => {
  const keys = ['managing_department_code', 'using_department_code', 'department_code', 'allocation', 'activity'];
  const sets = Array.from({length: 32}, (_, bits) => keys.filter((_, i) => bits & (1 << i))).filter(s => s.length > 1);
  const events = Array.from({length: 499}, (_, i) => ({fields: (sets[i] ?? sets.at(-1)).map(key => ({key}))}));
  const {total, groups} = changeCombinations(events);
  assert.equal(total, 499);
  assert.equal(groups.length, 26);
  assert.deepEqual(groups[0].keys, keys);
  assert.equal(groups[0].events.length, 474);
  assert.equal(groups[0].events.at(-1), events.at(-1));
  assert.deepEqual(groups.slice(1).map(g => g.keys), sets.slice(0, -1));
  assert.equal(new Set(groups.flatMap(g => g.events)).size, total);
});

test('invalid or reversed periods are not empty matches or silently widened filters', () => {
  const tick = '2026-01-01 00:00:00';
  for (const bad of [null, undefined, [], {}, 0, false, ' ', '0000-01-01', '2026-02-29', '2026-04-31',
    '2026-13-01', '2026-1-01', '2026-01-01 24:00:00', '2026-01-01 12:59:60', '2026-01-01 01:02',
    '2026-01-01T00:00:00Z', tick + 'Z', tick + '+09:00', tick + ' UTC', tick + '.0000001', tick + '.']) {
    assert.deepEqual(timelineWindow([], bad, ''), {error: 'start'});
    assert.deepEqual(timelineWindow([], '', bad), {error: 'end'});
  }
  assert.deepEqual(timelineWindow([], tick + '.000001', tick), {error: 'order'});
  assert.deepEqual(timelineWindow([], '2026-01-02', '2026-01-01'), {error: 'order'});
});

test('evidence window includes precisely the previous tick and change, even across a UTC boundary', () => {
  for (const [at, from, to] of [
    ['2026-01-01T00:00:00Z', '2025-12-31T23:59:59.999999Z', '2026-01-01T00:00:00.000001Z'],
    ['2024-02-29T23:59:59.999999Z', '2024-02-29T23:59:59.999998Z', '2024-03-01T00:00:00.000000Z'],
    ['1969-12-31T23:59:59.9Z', '1969-12-31T23:59:59.899999Z', '1969-12-31T23:59:59.900001Z'],
    ['2026-12-17T15:59:00.000001Z', '2026-12-17T15:59:00.000000Z', '2026-12-17T15:59:00.000002Z'],
    ['2026-12-17T15:59:00.123Z', '2026-12-17T15:59:00.122999Z', '2026-12-17T15:59:00.123001Z'],
  ]) assert.deepEqual(evidenceWindow(at), {from, to});
  for (const at of ['0001-01-01T00:00:00Z', '9999-12-31T23:59:59.999999Z', '2026-02-29T00:00:00Z',
    '2026-12-14T00:00:00.1111111Z', null]) assert.throws(() => evidenceWindow(at));
});

const changeAt = '2027-01-01T00:00:00Z';
const previousTick = '2026-12-31T23:59:59.999999Z';
const free = {allocation: 'FREE', valid_from: null, valid_to: null, last_seen: null, source: null,
  covered: true, coverage_reason: null, activity: 'QUIET', seen_during_assignment: false};
const lost = {...free, covered: false, coverage_reason: 'OUTAGE', activity: 'UNKNOWN'};
const assigned = {...free, allocation: 'ASSIGNED', valid_from: changeAt};
const observed = (row, at) => ({...row, last_seen: at, source: 'arp', activity: 'SEEN'});
const same = {observation: null, coverage: null, allocation: null, priorObservation: false};
const changes = (a, b) => evidenceChanges(a, b, changeAt);

test('evidence changes separate new observations, expiry and coverage even on the same tick', () => {
  const edge = observed(free, '2026-12-01T23:59:59.999999Z');
  const expired = {...edge, activity: 'QUIET'};
  const inclusive = observed(free, '2026-12-02T00:00:00Z');
  assert.deepEqual(changes(inclusive, inclusive), same);
  assert.deepEqual(changes(edge, expired), {...same, observation: 'EXPIRED'});
  assert.deepEqual(changes(edge, {...expired, ...lost, last_seen: edge.last_seen, source: edge.source}),
    {...same, observation: 'EXPIRED', coverage: 'LOST'});
  for (const before of [lost, free, inclusive, edge]) {
    assert.deepEqual(changes(before, observed(free, changeAt)),
      {...same, observation: 'NEW', coverage: before.covered ? null : 'RESTORED'});
  }
  assert.deepEqual(changes(free, lost), {...same, coverage: 'LOST'});
  assert.deepEqual(changes(lost, free), {...same, coverage: 'RESTORED'});
  assert.deepEqual(changes(lost, {...lost, coverage_reason: 'SAMPLED'}), {...same, coverage: 'REASON'});
  assert.deepEqual(changes(lost, lost), same);
  assert.deepEqual(changes(inclusive, observed(lost, inclusive.last_seen)), {...same, coverage: 'LOST'});
  const fresh = {...observed(lost, changeAt), allocation: 'ASSIGNED', valid_from: changeAt, seen_during_assignment: true};
  assert.deepEqual(changes(free, fresh), {...same, observation: 'NEW', coverage: 'LOST', allocation: 'CHANGED'});
});

test('allocation intervals do not transfer earlier observations or explain activity by themselves', () => {
  const earlier = observed(free, previousTick), next = observed(assigned, previousTick);
  assert.deepEqual(changes(free, assigned), {...same, allocation: 'CHANGED'});
  assert.deepEqual(changes(earlier, next), {...same, allocation: 'CHANGED', priorObservation: true});
  const old = {...next, valid_from: previousTick, valid_to: '2027-01-01T00:00:00.000000Z', seen_during_assignment: true};
  assert.deepEqual(changes(old, next), {...same, allocation: 'REPLACED', priorObservation: true});
  assert.deepEqual(changes(old, earlier), {...same, allocation: 'CHANGED'});
  assert.deepEqual(changes({...old, valid_to: null}, {...old, valid_to: null}), same);
  for (const [a, b] of [[earlier, free], [earlier, {...earlier, source: 'other'}], [free, earlier],
    [free, {...assigned, valid_from: previousTick}], [{...old, valid_to: null}, next],
    [{...old, valid_to: null}, earlier], [{...old, valid_to: null}, {...old, valid_to: '2027-01-02T00:00:00Z'}],
    [earlier, {...next, seen_during_assignment: true}], [earlier, {...earlier, activity: 'QUIET'}]]) {
    assert.throws(() => changes(a, b));
  }
});

test('supply is not the longest contiguous interval; unknown is not releasable', () => {
  const {blocks, departments, totals} = read();
  assert.equal(blocks[0].longest, 2);
  assert.equal(blocks[0].freeQuiet, 3);
  assert.equal(departments.groups.get('DEV').assignedQuiet, 0);
  assert.equal(totals.assignedUnknown, 1);
  assert.equal(totals.total, 4);
});

for (const [count, minimum] of [[256, 256], [255, 128], [128, 1]]) {
  test(`${count} visible quiet addresses in a /24 require a run of at least ${minimum}`, () => {
    const model = longest => read({total: count, blocks: [bucket(block, 'FREE', 'QUIET', count)],
      departments: [bucket(null, 'FREE', 'QUIET', count)], department_names: [], spans: [{block, longest}]});
    assert.equal(model(minimum).blocks[0].longest, minimum);
    if (count === 256) assert.throws(() => model(1), /Invalid rollup/);
    assert.throws(() => model(minimum - 1), /Invalid rollup/);
  });
}

test('fail closed on wrong range, discrepant buckets and false spatial evidence', () => {
  for (const extra of [{cidr: '10.11.0.0/16'}, {vrf: 'edge'}, {spans: []}, {spans: [...sample.spans, ...sample.spans]},
    {spans: [{block, longest: 4}]}, {spans: [{block, longest: 0}]}, {spans: [{block, longest: 1.5}]},
    {departments: [bucket(null), bucket('DEV', 'ASSIGNED', 'QUIET', 1)]},
    {blocks: [bucket(block), bucket('10.11.10.0/24', 'ASSIGNED', 'UNKNOWN', 1)]}]) {
    assert.throws(() => read(extra));
  }
  assert.equal(read({total: 0, blocks: [], departments: [], department_names: [], spans: []}).blocks.length, 0);
});

test('split verified candidates at missing addresses, owner changes and exclusions', () => {
  const items = [2, 3, 4, 6, 7, 8, 9, 10].map(host => ({ip: `10.10.10.${host}`, allocation: 'FREE',
    activity: 'QUIET', covered: true, managing_department_code: host < 4 ? 'IDC' : 'DEV', future_reserved: host === 8}));
  const flags = new Map(items.slice(0, -1).map((row, i) => [row.ip, {protected: i === 4, scheduled: i === 6}]));
  const result = candidateRuns(items, flags);
  assert.deepEqual(result.map(run => run.map(row => row.ip)), [['10.10.10.2', '10.10.10.3'], ['10.10.10.4'], ['10.10.10.6']]);
  assert.deepEqual(candidateRuns(items, new Map()), []);
});
