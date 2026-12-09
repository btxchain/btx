import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {buttonNamed, fire, installDom, settle} from './dom-stub.mjs';
import {swapnetWorkspace} from '../web/views/swapnet-workspace.js';

const observed=process.env.BTX_SWAPNET_OBSERVATIONS
  ? JSON.parse(readFileSync(process.env.BTX_SWAPNET_OBSERVATIONS,'utf8')).modes
  : {
    observe:{mode:{mode:'observe',discovery_enabled:true},offers:{offers:[],next_cursor:null}},
    recovery:{mode:{mode:'recovery',discovery_enabled:false},offers:{offers:[],next_cursor:null}},
  };

function mount(t,name,modeOverride){
  installDom();
  let current=observed[name];
  let modeError=null;
  let readinessError=null;
  let listError=null;
  let nextList=null;
  const bridge={
    epoch:1,
    async read(method){
      if(method==='getswapmode'){
        if(modeError)throw modeError;
        return {result:modeOverride??current.mode};
      }
      if(method==='listswappublicoffers'){
        if(listError)throw listError;
        if(nextList){
          const pending=nextList;
          nextList=null;
          return {result:await pending};
        }
        return {result:current.offers};
      }
      if(method==='listwallets')return {result:[]};
      if(method==='getswapreadiness'&&readinessError)throw readinessError;
      if(['getswapnetworkinfo','getswapreadiness','getswapauthinfo'].includes(method))return {result:{}};
      assert.fail(method);
    },
    prepare:()=>assert.fail('Market observation must stay read-only'),
    execute:()=>assert.fail('Market observation must stay read-only'),
  };
  const root=swapnetWorkspace({bridge});
  t.after(()=>root.dispose());
  return {root,
    use(name){current=observed[name];},
    failMode(error){modeError=error;},
    failReadiness(error){readinessError=error;},
    failList(error){listError=error;},
    delayNextList(promise){nextList=promise;},
    async click(label){
      const button=buttonNamed(root,label);
      assert.ok(button,label);
      fire(button,'click');
      await settle();
    },
  };
}

test('an empty market reports paused discovery while the node is in recovery',async t=>{
  const ui=mount(t,'recovery');
  await settle();
  assert.match(ui.root.textContent,/Mode: recovery\. Discovery: off/);
  assert.match(ui.root.textContent,/Public discovery is paused/);
  assert.doesNotMatch(ui.root.textContent,/Discovery remains active/);
});

test('an empty market retains its active discovery guidance in observe mode',async t=>{
  const ui=mount(t,'observe');
  await settle();
  assert.match(ui.root.textContent,/Mode: observe\. Discovery: on/);
  assert.match(ui.root.textContent,/No live public offers are known\. Discovery remains active/);
});

test('a separate readiness failure preserves the current native mode',async t=>{
  const ui=mount(t,'observe');
  ui.failReadiness(Error('Readiness temporarily unavailable'));
  await settle();
  assert.match(ui.root.textContent,/Readiness temporarily unavailable/);
  assert.match(ui.root.textContent,/Mode: observe\. Discovery: on/);
  assert.match(ui.root.textContent,/Discovery remains active/);

  ui.use('recovery');
  await ui.click('Refresh');
  assert.match(ui.root.textContent,/Readiness temporarily unavailable/);
  assert.match(ui.root.textContent,/Mode: recovery\. Discovery: off/);
  assert.match(ui.root.textContent,/Public discovery is paused/);
  assert.doesNotMatch(ui.root.textContent,/Discovery remains active/);
});

test('mode changes and unavailable observations update the already open Markets tab',async t=>{
  const ui=mount(t,'observe');
  await settle();
  ui.use('recovery');
  await ui.click('Refresh');
  assert.match(ui.root.textContent,/Public discovery is paused/);
  ui.use('observe');
  await ui.click('Refresh');
  assert.match(ui.root.textContent,/Discovery remains active/);
  ui.failMode(Error('Mode read unavailable'));
  await ui.click('Refresh');
  assert.match(ui.root.textContent,/Discovery status is unavailable/);
  assert.doesNotMatch(ui.root.textContent,/Discovery remains active|Public discovery is paused/);
});

test('a failed catalog read keeps the catalog error, even while discovery is paused',async t=>{
  const ui=mount(t,'recovery');
  ui.failList(Error('Native catalog unavailable'));
  await settle();
  assert.match(ui.root.textContent,/Native catalog unavailable/);
  assert.doesNotMatch(ui.root.textContent,/No live public offers are known/);
});

test('a node missing the discovery flag is shown as unknown in both places',async t=>{
  const ui=mount(t,'observe',{mode:'observe'});
  await settle();
  assert.match(ui.root.textContent,/Mode: observe\. Discovery: unknown/);
  assert.match(ui.root.textContent,/Discovery status is unavailable/);
  assert.doesNotMatch(ui.root.textContent,/Discovery remains active/);
});

test('a detached catalog reply cannot reclaim the visible caption during a failed refresh',async t=>{
  const ui=mount(t,'observe');
  await settle();
  let release;
  ui.delayNextList(new Promise(resolve=>{release=resolve;}));
  await ui.click('Refresh');
  await ui.click('Refresh');
  assert.match(ui.root.textContent,/Discovery remains active/);
  release(observed.observe.offers);
  await settle();
  ui.failMode(Error('Mode read unavailable'));
  await ui.click('Refresh');
  assert.match(ui.root.textContent,/Discovery status is unavailable/);
  assert.doesNotMatch(ui.root.textContent,/Discovery remains active/);
});
