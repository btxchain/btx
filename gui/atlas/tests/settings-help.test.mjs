import assert from 'node:assert/strict';
import {test} from 'node:test';
import {buttonNamed, fieldInput, findAll, fire, installDom, settle} from './dom-stub.mjs';
import {settingsView} from '../web/views/settings.js';

test('Settings identifies node RPC help and shows the plain index after a failed read', async () => {
  installDom();
  const calls = [];
  const index = '== Blockchain ==\ngetblockcount\n== Network ==\ngetpeerinfo';
  const app = {
    state: {state: {privacy: true}},
    preferences: {},
    bridge: {
      invoke: async () => ({}),
      read: async method => {
        calls.push(method);
        if (calls.length === 1) throw new Error('Node disconnected');
        if (calls.length === 2) return {ok: true};
        if (calls.length === 4) return {synthetic: true, result: 'Demo commands'};
        return {ok: true, result: index, observed_at: 23};
      },
    },
  };
  const view = settingsView(app);
  const control = buttonNamed(view, 'Read node RPC help');
  assert.ok(control, 'the control identifies the RPC help source');
  fire(control, 'click');
  await settle();
  assert.match(view.textContent, /Node disconnected/);
  assert.equal(findAll(document.body, n => n.tagName === 'DIALOG').length, 0);
  fire(control, 'click');
  await settle();
  assert.match(view.textContent, /RPC help text is unavailable/);
  assert.equal(findAll(document.body, n => n.tagName === 'DIALOG').length, 0);
  fire(control, 'click');
  await settle();
  assert.deepEqual(calls, ['help', 'help', 'help']);
  assert.doesNotMatch(view.textContent, /Node disconnected/);
  assert.doesNotMatch(view.textContent, /RPC help text is unavailable/);
  const [dialog] = findAll(document.body, n => n.tagName === 'DIALOG' && n.open);
  assert.ok(dialog);
  assert.equal(findAll(dialog, n => n.tagName === 'H2')[0].textContent, 'Node RPC help');
  assert.equal(findAll(dialog, n => n.tagName === 'PRE')[0].textContent, index);
  dialog.close();
  fire(control, 'click');
  await settle();
  const [demo] = findAll(document.body, n => n.tagName === 'DIALOG' && n.open);
  assert.equal(findAll(demo, n => n.tagName === 'H2')[0].textContent, 'Demo RPC help');
  assert.equal(findAll(demo, n => n.tagName === 'PRE')[0].textContent, 'Demo commands');
});

function configFixture() {
  installDom();
  const calls = [];
  const reads = new Map();
  const snapshots = {
    '': {section: '', hash: 'global-hash', values: {dbcache: '100'}},
    main: {section: 'main', hash: 'main-hash', values: {dbcache: '200'}},
    regtest: {section: 'regtest', hash: 'regtest-hash', values: {dbcache: '300'}},
  };
  const view = settingsView({
    state: {state: {privacy: true}},
    preferences: {},
    bridge: {
      invoke: async () => ({}),
      config: async (action, section, edit) => {
        calls.push({action, section, edit});
        if (action === 'read') return new Promise(resolve => reads.set(section, resolve));
        return snapshots[section];
      },
    },
  });
  const selector = findAll(view, node => node.tagName === 'SELECT' &&
    node.children.some(option => option.value === 'regtest'))[0];
  const edit = () => fieldInput(view, 'dbcache');
  const review = buttonNamed(view, 'Review changed values natively');
  const open = async () => {
    fire(buttonNamed(view, 'Open node configuration'), 'click');
    await settle();
  };
  const choose = section => {
    selector.value = section;
    fire(selector, 'change');
  };
  const resolve = async section => {
    assert.ok(reads.has(section), `the selected file was read for ${section}`);
    reads.get(section)(snapshots[section]);
    await settle();
  };
  const reviewCalls = () => calls.filter(call => call.action === 'apply');
  return {calls, choose, edit, open, resolve, review, reviewCalls};
}

test('changing config section reviews only the values and digest from the selected section', async () => {
  const {choose, edit, open, resolve, review, reviewCalls} = configFixture();
  await open();
  assert.equal(edit().value, '100', 'Global values were loaded');
  choose('regtest');
  if (edit() && !review.disabled) {
    edit().value = '333';
    fire(review, 'click');
    await settle();
  }
  assert.deepEqual(reviewCalls(), [], 'selecting regtest must never submit the old Global snapshot');
  assert.equal(edit(), undefined, 'old values are cleared while the new section loads');
  assert.equal(review.disabled, true);
  await resolve('regtest');
  assert.equal(edit().value, '300');
  assert.equal(review.disabled, false);
  edit().value = '333';
  fire(review, 'click');
  await settle();
  assert.deepEqual(reviewCalls(), [{
    action: 'apply', section: 'regtest',
    edit: {expected_hash: 'regtest-hash', section: 'regtest', values: {dbcache: '333'}},
  }]);
});

test('a late response for another selected config section cannot replace current inputs', async () => {
  const {choose, edit, open, resolve, review, reviewCalls} = configFixture();
  await open();
  choose('main');
  choose('regtest');
  await resolve('regtest');
  assert.equal(edit().value, '300');
  edit().value = '333';
  await resolve('main');
  assert.equal(edit().value, '333', 'a late main response preserves the current regtest edit');
  fire(review, 'click');
  await settle();
  assert.equal(reviewCalls()[0].edit.expected_hash, 'regtest-hash');
});

test('the Global config path supplies its original digest and exact changed values', async () => {
  const {edit, open, review, reviewCalls} = configFixture();
  await open();
  edit().value = '111';
  fire(review, 'click');
  await settle();
  assert.deepEqual(reviewCalls(), [{
    action: 'apply', section: '',
    edit: {expected_hash: 'global-hash', section: '', values: {dbcache: '111'}},
  }]);
});
