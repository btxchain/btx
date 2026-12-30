import test from 'node:test';import assert from 'node:assert/strict';
import {COIN,MAX_ATOMS,atoms,parseBTX,formatBTX,sumAmounts,formatUnit} from '../web/core/money.js';
import {JsonNumber,parseJson,parseJsonExact,encodeJson,plainNumbers,numeric,formatObservedTime} from '../web/core/json.js';
import {parseBTXUri,makePaymentUri} from '../web/core/uri.js';
import {Store,Ring,ByteCache,Poller,boundedMap} from '../web/core/store.js';
import {buildGraph,stablePosition,layoutGraph,descendants,topological} from '../web/core/graph.js';
import {validateSurface,resolveRef,redactAgentContext,surfaceDigest} from '../web/core/surface.js';
import {validateWorkflow,addEdge,compareEvaluations} from '../web/core/workflow.js';
import {validateCapture,captureGraph} from '../web/core/capture.js';
import {Camera,project,multiply,identity,perspective,lookAt} from '../web/render/math.js';
import {demoGraphSources} from '../web/fixtures/demo.js';

for(const [s,n]of [['0',0n],['0.00000001',1n],['1',COIN],['0.10000001',10000001n],['21000000',MAX_ATOMS]])test(`exact money ${s}`,()=>assert.equal(parseBTX(s),n));
for(const s of ['','+1','-1','-0','-0.000','1e-8','01','1.','1.000000001','21000000.00000001','NaN','Infinity',' 1','.1','0x1','1,23'])test(`reject money ${JSON.stringify(s)}`,()=>assert.throws(()=>parseBTX(s)));
test('money roundtrip 20,000 deterministic values',()=>{let n=1n;for(let i=0;i<20000;i++){n=(n*48271n)%MAX_ATOMS;assert.equal(parseBTX(formatBTX(n)),n);}});
test('money total cannot exceed range',()=>assert.throws(()=>sumAmounts([MAX_ATOMS.toString(),'1'])));
test('signed units are exact',()=>{assert.equal(formatUnit('-100000001','mBTX'),'-1000.00001 mBTX');assert.equal(formatBTX(100000000n,{trim:true}),'1');});
test('atoms canonical format',()=>{for(const x of ['01','-0','+1','1.0'])assert.throws(()=>atoms(x));});
test('lossless unsafe integers',()=>assert.equal(encodeJson(parseJson('{"x":9007199254740993}')),'{"x":9007199254740993}'));
test('lossless decimals',()=>assert.equal(encodeJson(parseJson('[0.00000001,1.12345678,-2.2e-99]')),'[0.00000001,1.12345678,-2.2e-99]'));
test('duplicate decoded keys denied',()=>{for(const s of ['{"a":1,"a":2}','{"a":1,"\\u0061":2}'])assert.throws(()=>parseJson(s));});
test('prototype names denied recursively',()=>{for(const k of ['__proto__','constructor','prototype'])assert.throws(()=>parseJson(`{"a":{"${k}":1}}`));});
test('depth, count and bytes bounded',()=>{assert.throws(()=>parseJson('['.repeat(40)+'0'+']'.repeat(40)));assert.throws(()=>parseJson('[1,2]',{maxNodes:2}));assert.throws(()=>parseJson('"🍊"',{maxBytes:3}));});
test('unpaired surrogates rejected',()=>{assert.throws(()=>parseJson('"\\ud800"'));assert.equal(parseJson('"\\ud83d\\ude00"'),'😀');});
test('trailing and malformed JSON',()=>{for(const s of ['[1,]','{"a":1,}','true false','01','{"a":NaN}','"\\x41"'])assert.throws(()=>parseJson(s));});
test('wire JS floats are rejected',()=>{assert.throws(()=>encodeJson([.1]));assert.equal(encodeJson([new JsonNumber('.1'.replace('.','0.'))]),'[0.1]');});
test('visual conversion never silently rounds large integers',()=>{assert.throws(()=>plainNumbers(parseJson('9007199254740993')));assert.equal(plainNumbers(parseJson('1.25')),1.25);});
test('exact parser alias',()=>assert.equal(parseJson,parseJsonExact));
test('telemetry numeric conversion',()=>{assert.equal(numeric('12.5'),12.5);assert.equal(numeric(null),null);assert.equal(numeric(true),null);});
test('observed time formats unix seconds in UTC',()=>{assert.equal(formatObservedTime(1700000000,'UTC'),'14 Nov 2023, 22:13:20 UTC');assert.equal(formatObservedTime('nope'),'nope');assert.equal(formatObservedTime(null),'—');});
const address='btx1q'+'a'.repeat(50);
test('payment URI roundtrip',()=>{const u=makePaymentUri({address,amount:'0.00000001',label:'Local & private'});const p=parseBTXUri(u);assert.equal(p.amount,'0.00000001');assert.equal(p.label,'Local & private');assert.equal(p.address,address);});
test('URI duplicate and remote requests rejected',()=>{for(const q of ['amount=1&amount=2','r=https://evil','req-x=1','amount=1e-8','label=%00','label=%XX','amount=1?amount=2'])assert.throws(()=>parseBTXUri(`btx:${address}?${q}`));});
test('model URI only preview',()=>{assert.equal(parseBTXUri('btx://abcdefghij').kind,'model');assert.throws(()=>parseBTXUri('btx://abcdefghij?x=1'));assert.throws(()=>parseBTXUri('https://example.com'));});
test('peer URI does not become a payment',()=>assert.equal(parseBTXUri('btx-p2p://'+'a'.repeat(56)+'.onion:29444').kind,'peer'));
test('store unsubscribe bounds',()=>{const s=new Store();let n=0;const f=s.subscribe(()=>n++);s.update({a:1});f();s.update({a:2});assert.equal(n,1);assert.equal(s.listenerCount,0);});
test('ring evicts oldest',()=>{const r=new Ring(3);for(let i=0;i<9;i++)r.push(i);assert.deepEqual(r.values(),[6,7,8]);});
test('cache count and byte bounds',()=>{const c=new ByteCache(10,2);c.set('a',1,4);c.set('b',2,4);c.get('a');c.set('c',3,4);assert.equal(c.get('b'),undefined);assert.equal(c.bytes,8);assert.throws(()=>c.set('d',4,11));});
test('invalid cache budgets rejected',()=>{assert.throws(()=>new ByteCache(0,0));assert.throws(()=>new ByteCache(10,0));});
test('bounded concurrency',async()=>{let active=0,max=0;const r=await boundedMap(Array.from({length:30},(_,i)=>i),3,async n=>{active++;max=Math.max(max,active);await new Promise(r=>setTimeout(r,1));active--;return n;});assert.equal(max,3);assert.equal(r.length,30);await assert.rejects(()=>boundedMap([1],0,async()=>0));});
test('poller never overlaps and stops',async()=>{let active=0,max=0,count=0;const p=new Poller(async()=>{active++;count++;max=Math.max(active,max);await new Promise(r=>setTimeout(r,4));active--;},{interval:1});p.start();await new Promise(r=>setTimeout(r,30));p.stop();const at=count;await new Promise(r=>setTimeout(r,10));assert.equal(max,1);assert.equal(count,at);});
test('no fabricated peers or lineage',()=>{const g=buildGraph({listmodels:{ok:true,result:[{model_id:'x',name:'Same name',incomplete:false,bytes_verified:true,lineage_id:'unverified'}]}});assert.equal(g.nodes.filter(x=>x.kind==='peer').length,0);assert.equal(g.nodes.filter(x=>x.kind==='lineage').length,0);assert.equal(g.complete,false);});
test('missing data is not successful',()=>assert.equal(buildGraph({}).nodes[0].state,'unavailable'));
test('expired peer remains stale',()=>{const g=buildGraph({getmodelnetworkinfo:{result:{native_participation:{peer_observations:[{transport_pin:'p',expires_at_ms:'1'}]}}}},{now:2});assert.equal(g.nodes.find(n=>n.kind==='peer').state,'stale');});
test('money peers and model peers share one map',()=>{const g=buildGraph({getblockchaininfo:{ok:true,result:{chain:'regtest'}},getpeerinfo:{result:[{id:1,addr:'127.0.0.1:1'}]},getmodelnetworkinfo:{result:{native_participation:{peer_observations:[{transport_pin:'model-peer'}]}}}},{privacy:true});assert.equal(g.nodes.filter(n=>n.network==='money').length,1);assert.equal(g.nodes.filter(n=>n.network==='models').length,1);assert.ok(g.edges.some(e=>e.kind==='OBSERVED_MONETARY_PEER'));assert.ok(g.edges.some(e=>e.kind==='OBSERVED_MODEL_PEER'));});
test('stable graph layout',()=>{assert.deepEqual(stablePosition('x',2),stablePosition('x',2));const g=buildGraph(demoGraphSources()),l=layoutGraph(g);assert.equal(l.positions.length,g.nodes.length*3);assert.ok(l.positions.every(Number.isFinite));});
test('bounded traversal of cyclic dense graph',()=>{const nodes=Array.from({length:80},(_,i)=>({id:String(i)})),edges=nodes.flatMap(a=>nodes.map(b=>({from:a.id,to:b.id})));assert.equal(descendants({nodes,edges},'0',20).size,20);});
test('topology rejects cycles and missing endpoints',()=>{assert.throws(()=>topological([{id:'a'}],[{from:'a',to:'a'}]));assert.throws(()=>topological([{id:'a'}],[{from:'a',to:'b'}]));});
const surface=()=>({schema:'btx.atlas.surface/1',id:'test',revision:1,title:'Observed status',sources:['getblockchaininfo'],root:{type:'metric',title:'Blocks',ref:'getblockchaininfo.blocks'}});
test('surface accepts only bounded read projections',()=>assert.equal(validateSurface(surface()).id,'test'));
test('surface rejects wallet source and executable HTML',()=>{let s=surface();s.sources=['getwalletinfo'];assert.throws(()=>validateSurface(s));s=surface();s.root={type:'html',html:'<script>steal()</script>'};assert.throws(()=>validateSurface(s));});
test('surface cannot issue RPCs or approvals',()=>{const s=surface();for(const action of ['rpc','execute','sign','approve','fetch']){s.root={type:'button',label:'Run',action,target:'sendtoaddress'};assert.throws(()=>validateSurface(s));}});
test('surface path cannot traverse prototype',()=>assert.throws(()=>resolveRef({},'getblockchaininfo.__proto__.x')));
test('surface unknown properties rejected',()=>{const s=surface();s.root.script='execute';assert.throws(()=>validateSurface(s));});
test('surface actual UTF-8 budget',()=>{const s=surface();s.root={type:'stack',children:Array.from({length:40},()=>({type:'text',text:'😀'.repeat(500)}))};assert.throws(()=>validateSurface(s));});
test('surface revision digest changes with data declaration',async()=>{const s=surface(),a=await surfaceDigest(s);s.revision=2;assert.notEqual(await surfaceDigest(s),a);});
test('agent context excludes wallets secrets endpoints and prompts',()=>{const c=redactAgentContext({getwalletinfo:{result:{private_key:'secret'}},getmodelnetworkinfo:{result:{enabled:true,path:'/secret',endpoint:'1.2.3.4',prompt:'secret'}}});const s=JSON.stringify(c);assert.ok(!s.includes('secret'));assert.ok(!s.includes('1.2.3.4'));assert.deepEqual(c.authorizes,[]);});
test('agent context reads native listmodels format from share.format',()=>{const c=redactAgentContext({listmodels:{result:{models:[{model_id:'m1',bytes_verified:true,incomplete:false,share:{format:'SafeTensors'}}]}}});assert.equal(c.models[0].format,'SafeTensors');});
const flow=()=>({schema:'btx.atlas.workflow/1',id:'test',status:'LOCAL_DRAFT_NOT_AUTHORIZED',nodes:[{id:'a',kind:'input',label:'Input',position:[0,0]},{id:'b',kind:'model',label:'Model',position:[200,0]}],edges:[]});
test('workflow cycle denied',()=>{const f=addEdge(flow(),'a','b');assert.throws(()=>addEdge(f,'b','a'));});
test('workflow is not executable authority',()=>assert.equal(validateWorkflow(flow()).status,'LOCAL_DRAFT_NOT_AUTHORIZED'));
test('comparison never fabricates qualification',()=>{const r=compareEvaluations({accuracy:.5},{accuracy:.6});assert.match(r[0].qualification,/not independently/);});
const capture=()=>({schema:'btx.atlas.capture/1',provenance:{model_id:'local-model',runtime:'local-test'},layers:[{id:'layer.0',metric:'mean',units:[{index:0,value:.5}]}]});
test('capture requires provenance and actual finite readings',()=>{const c=capture();validateCapture(c);c.layers[0].units[0].value=Infinity;assert.throws(()=>validateCapture(c));});
test('capture creates measured units not invented connections',()=>{const g=captureGraph(capture());assert.equal(g.nodes.length,2);assert.equal(g.edges.length,1);assert.equal(g.nodes[1].detail.value,.5);});
test('camera math finite through bounds',()=>{const c=new Camera();for(let i=0;i<100;i++){c.orbit(500,-500);c.zoom(-1000);}assert.ok(c.matrix(1.5).every(Number.isFinite));assert.deepEqual([...multiply(identity(),identity())],[...identity()]);});
test('camera target projects to centre',()=>{const c=new Camera();const p=project(c.matrix(1.5),[0,0,0],900,600);assert.ok(Math.abs(p[0]-450)<.01);assert.ok(Math.abs(p[1]-300)<.01);});

test('payment URIs use percent encoding for label and message spaces', () => {
  const uri = makePaymentUri({
    address,
    amount: '0.00000001',
    label: 'Rent July',
    message: 'Coffee and pastry',
  });
  assert.equal(uri, `btx:${address}?amount=0.00000001&label=Rent%20July&message=Coffee%20and%20pastry`);
});

test('payment URI literal plus escaping and legacy Atlas reads still work', () => {
  const uri = makePaymentUri({address, label: 'Fees+tax & duty'});
  assert.match(uri, /Fees%2Btax/);
  assert.equal(parseBTXUri(uri).label, 'Fees+tax & duty');
  assert.equal(parseBTXUri(`btx:${address}?label=Earlier+request&message=Fees%2Btax`).label, 'Earlier request');
  assert.equal(parseBTXUri(`btx:${address}?label=Earlier+request&message=Fees%2Btax`).message, 'Fees+tax');
});
