import assert from 'node:assert/strict';
import {test} from 'node:test';
import {swapnetView} from '../web/views/swapnet.js';
import {buttonNamed, fakeApp, fieldInput, findAll, fire, installDom, settle} from './dom-stub.mjs';

const fixtures = [
  ['listswappublicoffers', {limit: 2}, {offers: [], next_cursor: null}],
  ['getswapauthinfo', undefined, {principal: 'test-reader'}],
  ['inspectswapinvite', {uri: 'fixture-invitation'}, {endpoints: []}],
];

function openLookup(root, method) {
  const button = buttonNamed(root, method);
  assert.ok(button, `The SwapNet view exposes ${method}`);
  fire(button, 'click');
  return findAll(document.body, element => element.tagName === 'DIALOG').at(-1);
}

for (const [method, request, response] of fixtures) {
  test(`SwapNet looks up ${method} through the read bridge`, async t => {
    installDom();
    const app = fakeApp();
    app.state.state.wallet = '';
    const reads = [];
    let executed = 0;
    app.bridge.read = async (name, params, wallet) => {
      reads.push({name, params, wallet});
      return {result: name === method ? response : {}};
    };
    app.bridge.execute = async () => { executed += 1; };
    const root = swapnetView(app);
    t.after(() => app.cleanup());
    await settle();
    reads.length = 0;

    const dialog = openLookup(root, method);
    const submit = buttonNamed(dialog, 'Read observation');
    assert.ok(submit, `${method} must offer Read observation`);
    assert.equal(buttonNamed(dialog, 'Prepare for native review'), undefined);
    if (request !== undefined) {
      const input = fieldInput(dialog, 'request');
      assert.ok(input);
      input.value = JSON.stringify(request);
    }
    fire(submit, 'click');
    await settle();

    assert.deepEqual(reads, [{name: method, params: JSON.stringify(request === undefined ? [] : [request]), wallet: null}]);
    assert.equal(app.prepared.length, 0);
    assert.equal(executed, 0);
    assert.ok(dialog.textContent.includes(Object.keys(response)[0]));
  });
}

test('SwapNet policy editing still opens native review', async t => {
  installDom();
  const app = fakeApp();
  app.bridge.read = async () => ({result: {}});
  const root = swapnetView(app);
  t.after(() => app.cleanup());
  const dialog = openLookup(root, 'setswapassetpolicy');
  assert.ok(buttonNamed(dialog, 'Prepare for native review'));
  assert.equal(buttonNamed(dialog, 'Read observation'), undefined);
  await settle();
});
