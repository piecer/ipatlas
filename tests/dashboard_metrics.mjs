import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {test} from 'node:test';

const source = await readFile(new URL('../portal/metrics.js', import.meta.url));
const {dashboardModel, candidateRuns, verificationModel} = await import(`data:text/javascript;base64,${source.toString('base64')}`);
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
