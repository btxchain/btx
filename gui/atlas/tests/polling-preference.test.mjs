import assert from 'node:assert/strict';
import {test} from 'node:test';
import {fieldInput, fire, installDom, settle} from './dom-stub.mjs';
import {Poller, Store} from '../web/core/store.js';
import {settingsView} from '../web/views/settings.js';

function cadenceFixture(t, seconds, read) {
  installDom();
  t.mock.timers.enable({apis: ['setTimeout']});
  let calls = 0;
  const saved = [];
  const app = {
    state: new Store({privacy: true}),
    preferences: {pollSeconds: seconds, language: 'en'},
    poller: new Poller(async () => { calls++; await read?.(calls); }, {interval: seconds * 1000}),
    bridge: {invoke: async () => ({})},
    savePreferences() { saved.push(this.preferences.pollSeconds); },
  };
  const selector = fieldInput(settingsView(app), 'Observation cadence');
  assert.ok(selector);
  t.after(() => app.poller.stop());
  return {
    poller: app.poller, saved,
    get calls() { return calls; },
    async choose(next) { selector.value = String(next); fire(selector, 'change'); await settle(); },
    async tick(ms) { t.mock.timers.tick(ms); await settle(); },
  };
}

for (const [previous, next] of [[30, 5], [5, 30]]) {
  test(`Settings takes effect for the first pending read when cadence changes from ${previous}s to ${next}s`, async t => {
    const f = cadenceFixture(t, previous);
    f.poller.start();
    await settle();
    assert.equal(f.calls, 1);
    await f.choose(next);
    assert.deepEqual(f.saved, [next]);
    await f.tick(next * 1000 - 1);
    assert.equal(f.calls, 1, 'the pending read waits for the selected interval');
    await f.tick(1);
    assert.equal(f.calls, 2, 'the pending read runs at the selected interval');
  });
}

test('Settings changes during a read take effect without overlapping or restarting it', async t => {
  let finish;
  const pending = new Promise(resolve => { finish = resolve; });
  const f = cadenceFixture(t, 30, call => call === 1 ? pending : undefined);
  f.poller.start();
  await f.choose(5);
  await f.tick(30_000);
  assert.equal(f.calls, 1);
  finish();
  await settle();
  await f.tick(5_000);
  assert.equal(f.calls, 2);
});

test('Settings changes while polling is stopped wait until the poller starts', async t => {
  const f = cadenceFixture(t, 5);
  await f.choose(30);
  await f.tick(30_000);
  assert.equal(f.calls, 0);
  f.poller.start();
  await settle();
  await f.tick(5_000);
  assert.equal(f.calls, 1);
  await f.tick(25_000);
  assert.equal(f.calls, 2);
});
