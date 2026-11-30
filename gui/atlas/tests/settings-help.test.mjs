import assert from 'node:assert/strict';
import {test} from 'node:test';
import {buttonNamed, findAll, fire, installDom, settle} from './dom-stub.mjs';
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
