import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {test} from 'node:test';

const source = await readFile(new URL('../portal/metrics.js', import.meta.url));
const {dashboardModel, candidateRuns, verificationModel, ledgerPairModel} =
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
