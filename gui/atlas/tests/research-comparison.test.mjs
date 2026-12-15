import assert from 'node:assert/strict';
import {test} from 'node:test';
import {parseJsonExact, plainNumbers} from '../web/core/json.js';
import {compareEvaluations} from '../web/core/workflow.js';

function compare(parent, candidate) {
  const report = text => plainNumbers(parseJsonExact(text));
  return Object.fromEntries(compareEvaluations(report(parent), report(candidate))
    .map(row => [row.metric, row]));
}

test('research reports compare measured numbers and numeric strings, including zero', () => {
  const rows = compare('{"score":0,"latency":4.5,"count":"10"}', '{"score":0.75,"latency":0,"count":"12"}');
  assert.equal(rows.score.difference, 0.75);
  assert.equal(rows.latency.difference, -4.5);
  assert.equal(rows.count.difference, 2);
});

test('flags, blank fields and one-sided metrics remain reported without numeric deltas', () => {
  const rows = compare('{"flag":false,"blank":" ","missing":4,"tag":"trial"}',
                       '{"flag":true,"blank":2,"new":0,"tag":"complete"}');
  for (const name of ['flag', 'blank', 'missing', 'new', 'tag']) {
    assert.equal(rows[name].difference, null, name);
  }
  assert.equal(rows.flag.parent, false);
  assert.equal(rows.flag.candidate, true);
  assert.equal(rows.missing.candidate, 'unavailable');
  assert.equal(rows.new.parent, 'unavailable');
});
