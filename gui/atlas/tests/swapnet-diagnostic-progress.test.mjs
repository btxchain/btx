import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {buttonNamed, findAll, fire, installDom, settle} from './dom-stub.mjs';
import {swapnetView} from '../web/views/swapnet.js';

const readiness=process.env.BTX_SWAPNET_OBSERVATIONS
  ? JSON.parse(readFileSync(process.env.BTX_SWAPNET_OBSERVATIONS,'utf8')).modes.recovery.readiness
  : {participation:{mode:'recovery',discovery_enabled:false},automatic_spend_atoms:'0'};
const order=['getswapnetworkinfo','getswapbootstrapinfo','getswapdirectory','getswappairreference',
  'getswapvalidationinfo','getswaphealth','listswapassets','getswapcapabilities','getswapmode',
  'getswapreadiness','getsharedp2pinfo'];

function gate(){
  let resolve,reject;
  const promise=new Promise((done,fail)=>{resolve=done;reject=fail;});
  return {promise,resolve,reject};
}

function mount(t,{paused=null,wait=null}={}){
  installDom();
  const reads=[];
  const marker={epoch:1,async read(method,params,wallet){
    // The diagnostic gallery uses a two-argument read; workspace reads carry a wallet slot.
    if(wallet===undefined && method!=='listwallets'){
      reads.push(method);
      if(method===paused)return wait.promise;
      if(method==='getswapreadiness')return {result:readiness};
    }
    if(method==='listwallets')return {result:[]};
    if(method==='listswappublicoffers')return {result:{offers:[]}};
    return {result:{}};
  },prepare:()=>assert.fail('diagnostic read must not prepare'),execute:()=>assert.fail('diagnostic read must not execute')};
  const app={bridge:marker};
  const root=swapnetView(app);
  t.after(()=>app.cleanup());
  return {root,reads,
    panel:name=>findAll(root,node=>node.tagName==='SMALL'&&node.textContent===name)[0],
    refresh:buttonNamed(root,'Refresh'),
  };
}

test('a completed diagnostic is visible before the next serial read resolves',async t=>{
  const wait=gate();
  const ui=mount(t,{paused:'getswapbootstrapinfo',wait});
  await settle();
  assert.deepEqual(ui.reads,order.slice(0,2));
  const earlyVisible=Boolean(ui.panel('getswapnetworkinfo'));
  const refreshWasBusy=ui.refresh.disabled;
  wait.resolve({result:{}});
  await settle();
  assert.ok(earlyVisible,'the operator can already read completed network status');
  assert.ok(refreshWasBusy);
  assert.deepEqual(ui.reads,order);
  assert.ok(ui.panel('getsharedp2pinfo'));
});

test('a slow failing final diagnostic leaves earlier observations readable and finishes once',async t=>{
  const wait=gate();
  const ui=mount(t,{paused:'getsharedp2pinfo',wait});
  await settle();
  const readyEarly=Boolean(ui.panel('getswapreadiness'));
  wait.reject(Error('Shared P2P temporarily unavailable'));
  await settle();
  assert.ok(readyEarly,'completed native readiness is visible while the last check is pending');
  assert.match(ui.root.textContent,/Shared P2P temporarily unavailable/);
  assert.doesNotMatch(ui.root.textContent,/Reading this node/);
  assert.equal(ui.refresh.disabled,false);
  assert.deepEqual(ui.reads,order);
});

test('a healthy diagnostics refresh completes twice without duplicating panels',async t=>{
  const ui=mount(t);
  await settle();
  assert.ok(ui.panel('getswapnetworkinfo'));
  assert.equal(ui.refresh.disabled,false);
  fire(ui.refresh,'click');
  await settle();
  assert.deepEqual(ui.reads,[...order,...order]);
  const networkPanels=findAll(ui.root,node=>node.tagName==='SMALL'&&node.textContent==='getswapnetworkinfo');
  assert.equal(networkPanels.length,1);
  assert.equal(ui.refresh.disabled,false);
});
