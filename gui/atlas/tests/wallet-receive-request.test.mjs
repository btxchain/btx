import test from 'node:test';
import assert from 'node:assert/strict';
import {buttonNamed, fakeApp, fieldInput, findAll, fire, installDom, settle} from './dom-stub.mjs';
import {walletView} from '../web/views/wallet.js';

const address = 'btx1q' + 'a'.repeat(50);
const first = {amount:'1.25',label:'First invoice',message:'First order'};
const second = {amount:'9',label:'Second invoice',message:'Second order'};
const createLabel = 'Create receiving address — native review';

async function mountReceive(t) {
  const doc = installDom();
  const createElement = doc.createElement;
  doc.createElement = tag => {
    const element = createElement(tag);
    element.querySelectorAll = selector => findAll(element, node => node.tagName === selector.toUpperCase());
    if (tag === 'canvas') element.getContext = () => ({fillRect() {}});
    return element;
  };
  const previousStorage = globalThis.localStorage;
  const storage = new Map();
  globalThis.localStorage = {getItem: key => storage.get(key) ?? null, setItem: (key, value) => storage.set(key, value)};
  const app = fakeApp();
  app.preferences = {unit:'BTX'};
  app.state.update = fields => Object.assign(app.state.state, fields);
  app.bridge.epoch = 1;
  app.bridge.read = async method => {
    assert.equal(method, 'listwallets');
    return {result:['test'], epoch:1};
  };
  const pending = [], qrValues = [], copied = [];
  app.bridge.execute = id => new Promise((resolve, reject) => {
    pending.push({id, accept: () => resolve({result:address}), reject});
  });
  app.bridge.invoke = async (method, {text}) => {
    assert.equal(method, 'atlas_qr');
    qrValues.push(text);
    return {width:1,cells:[true]};
  };
  app.bridge.copy = async text => { copied.push(text); };
  const page = walletView(app, {tab:'Receive'});
  t.after(() => { app.cleanup(); globalThis.localStorage = previousStorage; });
  await settle();
  return {
    page, pending, prepared:app.prepared, qrValues, copied,
    form(fields) {
      for (const [field, caption] of [['amount','Amount (optional)'],['label','Label (optional)'],['message','Message (optional)']]) {
        fieldInput(page, caption).value = fields[field];
      }
      fieldInput(page, 'Address type').value = 'p2mr';
    },
    async create() {
      fire(buttonNamed(page, createLabel), 'click');
      await settle();
      return pending.at(-1);
    },
    saved: () => JSON.parse(storage.get('atlas.receive.v1') ?? '[]'),
  };
}

function renderedUri(page) {
  const receipt = findAll(page, node => node.dataset.printRoot === 'request')[0];
  return receipt && findAll(receipt, node => node.tagName === 'CODE')[1]?.textContent;
}
function fieldsOf(uri) {
  const u = new URL(uri);
  return {address:u.pathname, ...Object.fromEntries(u.searchParams)};
}
function savedFields({address, amount, label, message}) {
  return {address, amount, label, message};
}

test('a receiving request keeps its clicked fields after edits during the pending reply', async t => {
  const ui = await mountReceive(t);
  ui.form(first);
  const operation = await ui.create();
  assert.deepEqual(ui.prepared, [{method:'getnewaddress',json:['First invoice','p2mr'],context:'test'}]);
  assert.equal(operation.id, 'prepared-000000000000');

  ui.form(second);
  operation.accept();
  await settle();
  fire(buttonNamed(ui.page, 'Copy URI'), 'click');
  await settle();

  const rendered = renderedUri(ui.page);
  assert.equal(ui.qrValues[0], rendered);
  assert.equal(ui.copied[0], rendered);
  assert.deepEqual({uri:fieldsOf(rendered), saved:savedFields(ui.saved()[0])}, {
    uri:{address, ...first, amount:'1.25000000'},
    saved:{address, ...first},
  });
  assert.equal(fieldInput(ui.page, 'Amount (optional)').value, second.amount);
});

test('ordinary consecutive requests capture each click independently', async t => {
  const ui = await mountReceive(t);
  ui.form(first);
  (await ui.create()).accept();
  await settle();
  assert.deepEqual(fieldsOf(renderedUri(ui.page)), {address, ...first, amount:'1.25000000'});
  ui.form(second);
  (await ui.create()).accept();
  await settle();
  assert.deepEqual(fieldsOf(renderedUri(ui.page)), {address, ...second, amount:'9.00000000'});
  assert.deepEqual(ui.saved().map(savedFields), [{address,...second}, {address,...first}]);
  assert.deepEqual(ui.prepared.map(item => item.json[0]), [first.label, second.label]);
});

test('a declined native review leaves no request and allows another attempt', async t => {
  const ui = await mountReceive(t);
  ui.form(first);
  (await ui.create()).reject(new Error('Native review declined'));
  await settle();
  assert.match(ui.page.textContent, /Native review declined/);
  assert.equal(renderedUri(ui.page), undefined);
  assert.deepEqual(ui.saved(), []);
  assert.deepEqual(ui.qrValues, []);
  assert.equal(buttonNamed(ui.page, createLabel).disabled, false);
});
