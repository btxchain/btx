import test from 'node:test';
import assert from 'node:assert/strict';
import {researchView} from '../web/views/research.js';
import {buttonNamed, fakeApp, findAll, fire, installDom, settle} from './dom-stub.mjs';

function deferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return {promise, resolve, reject};
}

function installSceneEnv() {
  const doc = installDom();
  const baseCreate = doc.createElement.bind(doc);
  const observers = [];
  const rafs = new Map();
  let nextRaf = 1;

  doc.createElement = (tag) => {
    const node = baseCreate(tag);
    node.style = {};
    node.getContext = () => null;
    node.getBoundingClientRect = () => ({width: 800, height: 440});
    node.removeEventListener = (type, fn) => {
      const idx = node.listeners.findIndex((x) => x.type === type && x.fn === fn);
      if (idx >= 0) node.listeners.splice(idx, 1);
    };
    node.querySelectorAll = (sel) => findAll(node, (n) => n.tagName === String(sel).toUpperCase());
    return node;
  };

  class FakeResizeObserver {
    constructor(cb) {
      this.cb = cb;
      this.observed = [];
      this.disconnected = false;
      observers.push(this);
    }
    observe(target) {
      this.observed.push(target);
    }
    disconnect() {
      this.disconnected = true;
    }
  }

  globalThis.ResizeObserver = FakeResizeObserver;
  globalThis.requestAnimationFrame = (cb) => {
    const id = nextRaf++;
    rafs.set(id, cb);
    return id;
  };
  globalThis.cancelAnimationFrame = (id) => {
    rafs.delete(id);
  };

  return {observers, rafs};
}

const VALID_CAPTURE = JSON.stringify({
  schema: 'btx.atlas.capture/1',
  provenance: {model_id: 'btx-model/v1', runtime: 'local-cpu'},
  layers: [{id: 'layer0', metric: 'l2', units: [{index: 0, value: 0.5}]}],
});

const SAMPLE_HEADER = {
  tensors: [{name: 'w0', dtype: 'F32', shape: [2, 2], bytes: 16}],
};

test('inspecting SafeTensors metadata disposes the active capture scene before replacing DOM', async () => {
  const {observers, rafs} = installSceneEnv();
  const app = fakeApp();
  app.bridge.document = async (kind) => {
    if (kind === 'import') return {text: VALID_CAPTURE, digest: 'abc123'};
    if (kind === 'tensor_header') return SAMPLE_HEADER;
    throw Error(`unexpected document kind: ${kind}`);
  };

  const root = researchView(app);
  fire(buttonNamed(root, 'Open measured activation capture'), 'click');
  await settle();

  assert.equal(observers.length, 1);
  assert.equal(observers[0].disconnected, false);
  const canvasesBefore = findAll(root, (n) => n.tagName === 'CANVAS');
  assert.equal(canvasesBefore.length, 1);
  assert.ok(canvasesBefore[0].listeners.length > 0);

  fire(buttonNamed(root, 'Inspect SafeTensors metadata'), 'click');
  await settle();

  assert.equal(observers[0].disconnected, true, 'active Scene ResizeObserver must be disconnected');
  assert.equal(canvasesBefore[0].listeners.length, 0, 'canvas listeners must be removed on dispose');
  assert.equal(rafs.size, 0, 'pending animation frames must be cancelled on dispose');
  assert.equal(findAll(root, (n) => n.tagName === 'CANVAS').length, 0);
  assert.ok(root.textContent.includes('Header-only structure inspection.'));
});

test('stale async capture/header responses and post-cleanup resolutions are ignored', async () => {
  const {observers} = installSceneEnv();
  const app = fakeApp();
  const pendingImport = deferred();
  const pendingHeader = deferred();
  app.bridge.document = (kind) => {
    if (kind === 'import') return pendingImport.promise;
    if (kind === 'tensor_header') return pendingHeader.promise;
    throw Error(`unexpected document kind: ${kind}`);
  };

  const root = researchView(app);
  // Start capture first, then start header inspection before capture resolves.
  fire(buttonNamed(root, 'Open measured activation capture'), 'click');
  fire(buttonNamed(root, 'Inspect SafeTensors metadata'), 'click');

  // Header resolves first (latest request).
  pendingHeader.resolve(SAMPLE_HEADER);
  await settle();
  assert.ok(root.textContent.includes('Header-only structure inspection.'));

  // Stale capture resolves later: must NOT overwrite the header view or create a Scene.
  pendingImport.resolve({text: VALID_CAPTURE, digest: 'stale-digest'});
  await settle();
  assert.equal(observers.length, 0, 'stale capture must not construct a Scene');
  assert.equal(findAll(root, (n) => n.tagName === 'CANVAS').length, 0);
  assert.ok(root.textContent.includes('Header-only structure inspection.'));
  assert.ok(!root.textContent.includes('stale-digest'));

  // Now start a new capture and unmount (app.cleanup) before it resolves.
  const afterCleanupImport = deferred();
  app.bridge.document = () => afterCleanupImport.promise;
  fire(buttonNamed(root, 'Open measured activation capture'), 'click');
  app.cleanup();

  afterCleanupImport.resolve({text: VALID_CAPTURE, digest: 'post-cleanup'});
  await settle();
  assert.equal(observers.length, 0, 'post-cleanup capture must not construct a leaked Scene');
  assert.ok(!root.textContent.includes('post-cleanup'));
});
