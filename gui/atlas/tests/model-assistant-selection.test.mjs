import {test} from 'node:test';
import assert from 'node:assert/strict';
import {assistant} from '../web/components/assistant.js';
import {buttonNamed, findAll, fire, installDom, settle} from './dom-stub.mjs';

const models = [
  {model_id: 'model-a', name: 'Model A', bytes_verified: true, incomplete: false},
  {model_id: 'model-b', name: 'Model B', bytes_verified: true, incomplete: false},
];

function mount({initial = null, selected = '', observe = async () => {}, approve = async () => {}, generate = async () => {}} = {}) {
  installDom();
  const granted = model => ({model, remaining: 3, expires_at_ms: Date.now() + 60_000});
  let current = initial ? granted(initial) : null;
  const grants = [], questions = [];
  const app = {
    state: {state: {sources: {listmodels: {result: {models}}}}},
    bridge: {
      async agent(action, {model, question} = {}) {
        switch (action) {
          case 'status':
            await observe();
            return current && {...current};
          case 'grant':
            grants.push(model);
            await approve(model);
            current = granted(model);
            return {...current};
          case 'revoke':
            current = null;
            return {revoked: true};
          case 'ask': {
            const active = current;
            if (!active) throw Object.assign(Error('No active session'), {code: 'AGENT_CONSENT'});
            questions.push({model: active.model, question});
            await generate(active.model);
            return {text: 'Generated example', model: active.model, reads: [], remaining: --active.remaining};
          }
          default: assert.fail(action);
        }
      },
    },
  };
  const root = assistant(app, selected || null);
  const [select] = findAll(root, n => n.tagName === 'SELECT');
  const [input] = findAll(root, n => n.tagName === 'TEXTAREA');
  const [form] = findAll(root, n => n.tagName === 'FORM');
  select.value = selected; // The DOM stub does not apply selected option values.
  const pick = model => { select.value = model; fire(select, 'change'); };
  const grant = () => fire(buttonNamed(root, 'Authorize local session'), 'click');
  const ask = () => fire(form, 'submit');
  const revoke = () => fire(buttonNamed(root, 'Revoke'), 'click');
  return {root, input, select, pick, grant, ask, revoke, grants, questions};
}

test('changing the picker does not route a question to the previous local model', async () => {
  const view = mount({selected: 'model-a'});
  await settle();
  view.grant();
  await settle();
  view.pick('model-b');
  view.input.value = 'Original question';
  view.ask();
  await settle();
  assert.deepEqual(view.questions, [], 'The selected model was B. No question should go to A.');
  assert.equal(view.input.value, 'Original question');
  assert.match(view.root.textContent, /Active model: Model A/);
  view.grant();
  await settle();
  view.ask();
  await settle();
  assert.deepEqual(view.questions, [{model: 'model-b', question: 'Original question'}]);
  assert.match(view.root.textContent, /LOCAL · Model B/);
});

test('an existing matching native session can be used after reopening', async () => {
  const view = mount({initial: 'model-b', selected: 'model-b'});
  await settle();
  assert.match(view.root.textContent, /Active model: Model B/);
  view.input.value = 'Continue the session';
  view.ask();
  await settle();
  assert.deepEqual(view.grants, []);
  assert.deepEqual(view.questions, [{model: 'model-b', question: 'Continue the session'}]);
});

test('changing to a model during a delayed grant keeps Ask unavailable', async () => {
  let finish;
  const view = mount({selected: 'model-a', approve: () => new Promise(resolve => { finish = resolve; })});
  await settle();
  view.grant();
  view.pick('model-b');
  view.input.value = 'Wait for B';
  view.ask();
  await settle();
  assert.deepEqual(view.questions, []);
  assert.equal(view.input.value, 'Wait for B');
  finish();
  await settle();
  view.ask();
  await settle();
  assert.deepEqual(view.questions, []);
  assert.match(view.root.textContent, /Active model: Model A/);
});

test('a declined replacement keeps the prior session and its identity intact', async () => {
  const view = mount({initial: 'model-a', selected: 'model-b',
    approve: async () => { throw Error('Request declined'); }});
  await settle();
  view.grant();
  await settle();
  assert.match(view.root.textContent, /Request declined/);
  assert.match(view.root.textContent, /Active model: Model A/);
  view.input.value = 'Still waiting';
  view.ask();
  await settle();
  assert.deepEqual(view.questions, []);
  view.pick('model-a');
  view.ask();
  await settle();
  assert.deepEqual(view.questions, [{model: 'model-a', question: 'Still waiting'}]);
});

test('revoking the current session leaves the prompt available for a future grant', async () => {
  const view = mount({initial: 'model-a', selected: 'model-a'});
  await settle();
  view.revoke();
  await settle();
  view.input.value = 'Keep this draft';
  view.ask();
  await settle();
  assert.deepEqual(view.questions, []);
  assert.equal(view.input.value, 'Keep this draft');
});

test('a delayed answer identifies the model that received the question', async () => {
  let finish;
  const view = mount({initial: 'model-a', selected: 'model-a',
    generate: () => new Promise(resolve => { finish = resolve; })});
  await settle();
  view.input.value = 'Question for A';
  view.ask();
  view.pick('model-b');
  finish();
  await settle();
  assert.deepEqual(view.questions, [{model: 'model-a', question: 'Question for A'}]);
  assert.match(view.root.textContent, /LOCAL · Model A/);
});

test('a failed status read leaves session state unknown until a successful grant', async () => {
  const view = mount({selected: 'model-a', observe: async () => { throw Error('Status unavailable'); }});
  await settle();
  assert.match(view.root.textContent, /Local session status unavailable/);
  assert.match(view.root.textContent, /Status unavailable/);
  view.input.value = 'Waiting for a session';
  view.ask();
  await settle();
  assert.deepEqual(view.questions, []);
  assert.equal(view.input.value, 'Waiting for a session');
  view.grant();
  await settle();
  view.ask();
  await settle();
  assert.deepEqual(view.questions, [{model: 'model-a', question: 'Waiting for a session'}]);
});
