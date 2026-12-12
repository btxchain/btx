import assert from 'node:assert/strict';
import {test} from 'node:test';
import {buttonNamed, fieldInput, findAll, fire, installDom, settle} from './dom-stub.mjs';
import {Store} from '../web/core/store.js';
import {walletView} from '../web/views/wallet.js';

async function mount(execute, afterList, wallets = ['alpha']) {
  const doc = installDom();
  const create = doc.createElement;
  doc.createElement = tag => {
    const element = create(tag);
    element.querySelectorAll = selector => findAll(element, n => n.tagName === selector.toUpperCase());
    return element;
  };
  let loaded = wallets;
  let listReads = 0;
  let operation;
  const overviewWallets = [];
  const app = {
    preferences: {unit: 'BTX'},
    state: new Store({wallet: null, privacy: false}),
    refreshSoon() {},
    bridge: {
      epoch: 4,
      supported: () => true,
      async read(method, _params, wallet) {
        if (method === 'listwallets') {
          listReads++;
          return listReads > 1 && afterList ? afterList() : {result: loaded, epoch: 4};
        }
        if (method === 'getwalletinfo') {
          overviewWallets.push(wallet);
          return {result: {private_keys_enabled: false}};
        }
        if (method === 'getbalances') return {result: {mine: {trusted: '17'}}};
        assert.equal(method, 'listtransactions');
        return {result: []};
      },
      async prepare(method) {
        operation = method;
        return {id: 'prepared-fixture'};
      },
      async execute() {
        loaded = await execute(operation);
        return {ok: true, result: null, epoch: 4};
      },
    },
  };
  const root = walletView(app);
  doc.body.append(root);
  await settle();
  const picker = fieldInput(root, 'Loaded wallet');
  if (wallets.length === 1 && wallets[0] === 'alpha') {
    assert.equal(picker.value, 'alpha');
    assert.match(root.textContent, /17\.00000000 BTX/);
  }
  return {
    app, root, picker, overviewWallets,
    get reads() { return listReads; },
    choices() { return picker.children.map(option => option.value); },
    async run(label) {
      const button = buttonNamed(root, label);
      assert.ok(button, label);
      fire(button, 'click');
      const dialog = doc.body.children.find(element => element.tagName === 'DIALOG');
      assert.ok(dialog);
      if (label === 'Open') fieldInput(dialog, 'filename').value = 'beta';
      fire(buttonNamed(dialog, 'Prepare for native review'), 'click');
      await settle();
      return dialog;
    },
  };
}

test('confirmed Open adds the new wallet without losing the current selection', async () => {
  const ui = await mount(method => {
    assert.equal(method, 'loadwallet');
    return ['alpha', 'beta'];
  });
  await ui.run('Open');
  assert.deepEqual(ui.choices(), ['', 'alpha', 'beta'], 'the open wallet is selectable without navigating');
  assert.equal(ui.picker.value, 'alpha');
  assert.equal(ui.app.state.state.wallet, 'alpha');
  assert.equal(ui.reads, 2);
});

test('confirmed Close removes a closed selection and its balance', async () => {
  const ui = await mount(method => {
    assert.equal(method, 'unloadwallet');
    return ['beta'];
  });
  fire(buttonNamed(ui.root, 'Manage'), 'click');
  await ui.run('Close wallet');
  assert.deepEqual(ui.choices(), ['', 'beta'], 'the closed wallet disappears without navigating');
  assert.equal(ui.picker.value, '', 'closing a wallet does not automatically select a different one');
  assert.equal(ui.app.state.state.wallet, null);
  assert.doesNotMatch(ui.root.textContent, /17\.00000000 BTX/);
  assert.equal(ui.reads, 2);
});

test('a declined native confirmation leaves the loaded list and wallet untouched', async () => {
  const ui = await mount(() => { throw new Error('Approval declined'); });
  const dialog = await ui.run('Open');
  assert.match(dialog.textContent, /Approval declined/);
  assert.deepEqual(ui.choices(), ['', 'alpha']);
  assert.equal(ui.picker.value, 'alpha');
  assert.equal(ui.reads, 1);
});

test('a native result after leaving the Wallet workspace does not reload the abandoned view', async () => {
  let finish;
  const pending = new Promise(resolve => { finish = resolve; });
  const ui = await mount(() => pending);
  await ui.run('Open');
  ui.app.cleanup?.();
  ui.root.remove();
  finish(['alpha', 'beta']);
  await settle();
  assert.equal(ui.reads, 1);
});


test('a refreshed list from a different connection cannot replace the active wallet', async () => {
  const ui = await mount(() => ['alpha', 'beta'], () => ({result: ['other'], epoch: 5}));
  await ui.run('Open');
  assert.equal(ui.reads, 2);
  assert.equal(ui.app.bridge.epoch, 4, 'the renderer has not received the change of connection yet');
  assert.deepEqual(ui.choices(), ['', 'alpha']);
  assert.equal(ui.picker.value, 'alpha');
  assert.equal(ui.app.state.state.wallet, 'alpha');
});

test('a failed list refresh keeps the current wallet and reports the read failure', async () => {
  const ui = await mount(() => ['alpha', 'beta'], () => { throw new Error('Wallet list unavailable'); });
  await ui.run('Open');
  assert.match(ui.root.textContent, /Could not refresh loaded wallets: Wallet list unavailable/);
  assert.deepEqual(ui.choices(), ['', 'alpha']);
  assert.equal(ui.picker.value, 'alpha');
});

test('the unnamed wallet is selectable without selecting a wallet implicitly', async () => {
  const ui = await mount(() => ['alpha'], undefined, ['', 'alpha', 'Unnamed wallet (empty name)', '@atlas-unnamed-wallet']);
  assert.match(ui.root.textContent, /No loaded wallet selected/);
  assert.deepEqual(ui.overviewWallets, []);
  const unnamed = ui.picker.children.find(option => option.textContent === 'Unnamed wallet (empty name)');
  assert.ok(unnamed);
  const namedLikeUnnamed = ui.picker.children.find(option => option.value === 'Unnamed wallet (empty name)');
  assert.notEqual(namedLikeUnnamed.textContent, unnamed.textContent);
  assert.notEqual(unnamed.value, '');
  assert.notEqual(unnamed.value, '@atlas-unnamed-wallet');
  ui.picker.value = unnamed.value;
  fire(ui.picker, 'change');
  await settle();
  assert.equal(ui.app.state.state.wallet, '');
  assert.deepEqual(ui.overviewWallets, ['']);
  assert.match(ui.root.textContent, /17\.00000000 BTX/);

  ui.picker.value = 'alpha';
  fire(ui.picker, 'change');
  await settle();
  assert.deepEqual(ui.overviewWallets, ['', 'alpha']);

  ui.picker.value = '';
  fire(ui.picker, 'change');
  await settle();
  assert.equal(ui.app.state.state.wallet, null);
  assert.match(ui.root.textContent, /No loaded wallet selected/);
  assert.deepEqual(ui.overviewWallets, ['', 'alpha']);
});
