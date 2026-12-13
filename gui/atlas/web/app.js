import {Bridge,isNative} from './core/bridge.js';
import {syncBanner} from './core/qt-gaps.js';
import {Store,Ring,Poller,boundedMap} from './core/store.js';
import {buildGraph} from './core/graph.js';
import {parseBTXUri} from './core/uri.js';
import {OPERATIONS} from './core/catalog.js';
import {paletteEntries} from './core/palette.js';
import {CATALOG_LANGS,t,fontFamily} from './core/i18n.js';
import {txExplorerTemplate} from './core/qt-surface.js';
import {el,button,field,note,badge,metric,dialog,jsonView,toast,heading} from './components/ui.js';
import {assistant} from './components/assistant.js';
import {renderSurface,loadSurfaces,saveSurface,deleteSurface} from './components/surfaces.js';
import {openuiSection} from './components/openui-panel.js';
import {validateSurface} from './core/surface.js';
import {parseJsonExact,plainNumbers} from './core/json.js';
import {networkView} from './views/network.js';
import {atlasView} from './views/atlas.js';
import {modelsView} from './views/models.js';
import {walletView} from './views/wallet.js';
import {workView} from './views/work.js';
import {researchView} from './views/research.js';
import {neuronLabView} from './neuronlab/view.js';
import {settingsView} from './views/settings.js';
import {observationView,activityView,toolsView} from './views/observations.js';
import {swapnetView} from './views/swapnet.js';
import {operationDialog} from './views/operations.js';
const VIEWS=[['network','◎','Network'],['atlas','◈','Atlas'],['models','▤','Models'],['swapnet','⇌','SwapNet'],['swarms','⌘','Swarms'],['work','⊞','Work'],['research','⌬','Research'],['neuronlab','⠿','Neuron Lab'],['economy','◇','Economy'],['compute','▥','Compute'],['mining','⊡','Mining'],['wallet','▱','Wallet'],['activity','≋','Activity'],['tools','⌁','Tools'],['settings','⚙','Settings']];
const READS=['getblockchaininfo','getnetworkinfo','getmodelnetworkinfo','getpeerinfo','listmodels','getmodeltransfers','getmodelhostprofile','getmininginfo','getmempoolinfo','getsetupstatus','getnettotals'];
function preferences(){const defaults={privacy:true,unit:'BTX',pollSeconds:10,endpoint:'',camera:{},displayAddresses:true,coinControl:true,peerStripes:false,subtractFee:false,txExplorer:'',language:'en',fontMoney:'',fontQr:''};try{const raw=localStorage.getItem('atlas.preferences.v1');if(!raw||raw.length>8192)return defaults;const p=JSON.parse(raw);const flag=(value,fallback)=>typeof value==='boolean'?value:fallback;const language=typeof p.language==='string'&&(CATALOG_LANGS.includes(p.language)||p.language==='en')?p.language:'en';return{privacy:p.privacy!==false,unit:['BTX','mBTX','atoms'].includes(p.unit)?p.unit:'BTX',pollSeconds:[5,10,30].includes(p.pollSeconds)?p.pollSeconds:10,endpoint:typeof p.endpoint==='string'&&p.endpoint.length<100?p.endpoint:'',camera:p.camera&&typeof p.camera==='object'?p.camera:{},displayAddresses:flag(p.displayAddresses,true),coinControl:flag(p.coinControl,true),peerStripes:flag(p.peerStripes,false),subtractFee:flag(p.subtractFee,false),txExplorer:txExplorerTemplate(p.txExplorer),language,fontMoney:fontFamily(p.fontMoney),fontQr:fontFamily(p.fontQr)};}catch{return defaults;}}
class Application{
 constructor(){this.bridge=new Bridge();this.preferences=preferences();this.state=new Store({sources:{},privacy:this.preferences.privacy,wallet:null,view:'network'});this.events=new Ring(256);this.cleanup=()=>{};this.assistantElement=null;this.selectedCoins=[];this.mempoolSamples=[];this.alive=true;this.sequence=0;this.poller=new Poller(live=>this.refresh(live),{interval:this.preferences.pollSeconds*1000,onError:e=>this.event('read_error',e.message)});this.shell();this.navigate('network');
  document.addEventListener('visibilitychange',()=>{if(document.hidden)this.poller.stop();else if(this.bridge.connected)this.poller.start();});window.addEventListener('pagehide',()=>this.dispose(),{once:true});document.addEventListener('keydown',e=>{if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'){e.preventDefault();this.commandPalette();}if(e.key==='Escape'&&this.assistantElement){this.assistantElement.remove();this.assistantElement=null;}});
  this.bridge.status().then(s=>{if(s.connected){this.poller.start();this.bridge.discover().catch(()=>{});}this.status();}).catch(e=>this.event('status_error',e.message));
 }
 shell(){const app=document.querySelector('#app');this.connection=el('span',{class:'node-status'});this.modeBadge=badge('Not connected','warning');this.footer=el('span');this.sourceStatus=el('span',{class:'tail'});
  const top=el('header',{class:'topbar'},el('div',{class:'brand'},el('img',{src:'./mark.svg',alt:''}),el('div',{class:'wordmark'},'BTX',el('span',{},' ATLAS'))),button('Search objects, actions and workspaces…',()=>this.commandPalette(),'global-search'),el('span',{class:'key'},'⌘ K'),el('div',{class:'spacer'}),this.connection,this.modeBadge,button('Assistant',()=>this.openAssistant(),'primary'),button('Connect',()=>this.connectDialog()));
  this.nav=el('nav',{class:'sidebar','aria-label':'Primary workspaces'},el('div',{class:'nav-label'},'This node'));
  for(const[id,glyph,label]of VIEWS){if(id==='models')this.nav.append(el('div',{class:'nav-label'},'On this network'));if(id==='wallet')this.nav.append(el('div',{class:'nav-label'},'Wallet'));const text=t(label,this.preferences.language);this.nav.append(button('',()=>this.navigate(id),'nav-item',{'aria-label':text,dataset:{view:id}}));this.nav.lastChild.append(el('span',{class:'glyph','aria-hidden':true},glyph),el('span',{class:'nav-text'},text));}
  this.nav.append(el('div',{class:'bottom'},button('OpenUI',()=>dialog('OpenUI',el('div',{class:'surface-stack'},note('A program describes this node. It cannot spend or change peers.'),openuiSection(this))),'nav-item'),button('Read-only surfaces',()=>this.surfaceLibrary(),'nav-item'),el('div',{class:'build'},'0.1.0 · SOURCE CANDIDATE',el('br'),'Not release qualified')));
  this.workspace=el('main',{id:'workspace',tabindex:-1});this.syncBar=el('div',{class:'sync-banner',hidden:true,role:'status','aria-live':'polite'});app.replaceChildren(top,this.syncBar,this.nav,this.workspace,el('footer',{class:'statusbar'},this.footer,el('span',{},'No automatic spend'),this.sourceStatus));this.applyPeerStripes();this.applyPresentation();
 }
 status(){const mode=this.bridge.mode;this.modeBadge.textContent=mode==='demo'?'SYNTHETIC DEMO':this.bridge.connected?'LIVE LOCAL':'NOT CONNECTED';this.modeBadge.className=`badge ${mode==='demo'||!this.bridge.connected?'warning':'cyan'}`;const chain=this.state.state.sources.getblockchaininfo?.result;this.connection.textContent=chain?`${chain.chain} · ${chain.blocks} blocks`:'Local-first environment';this.footer.textContent=mode==='demo'?'DEMO DATA · NO NODE OR WALLET':'btxd owns consensus, keys and model authority';this.sourceStatus.textContent=this.lastObserved?`Observed ${new Date(this.lastObserved).toLocaleTimeString()} · partial local scope`:'No observations';this.paintSync(chain);this.applyPeerStripes();}
 paintSync(chain){const sync=syncBanner(chain)||{};const visible=sync.visible===true;this.syncBar.hidden=!visible;if(!visible){this.syncBar.replaceChildren();delete this.syncBar.dataset.title;delete this.syncBar.dataset.detail;return;}const title=sync.title==null?'':String(sync.title),detail=sync.detail==null?'':String(sync.detail);if(this.syncBar.dataset.title===title&&this.syncBar.dataset.detail===detail)return;this.syncBar.dataset.title=title;this.syncBar.dataset.detail=detail;this.syncBar.replaceChildren(el('strong',{},title),el('span',{},detail));}
 applyPeerStripes(){const on=this.preferences.peerStripes===true;document.documentElement.classList.toggle('peer-stripes',on);for(const node of document.querySelectorAll('[data-stripe]'))node.classList.toggle('peer-stripes',on);}
 applyPresentation(){const language=typeof this.preferences.language==='string'&&(CATALOG_LANGS.includes(this.preferences.language)||this.preferences.language==='en')?this.preferences.language:'en';this.preferences.language=language;const money=fontFamily(this.preferences.fontMoney),qr=fontFamily(this.preferences.fontQr);this.preferences.fontMoney=money;this.preferences.fontQr=qr;const root=document.documentElement;root.lang=language;if(money)root.style.setProperty('--font-money',money);else root.style.removeProperty('--font-money');if(qr)root.style.setProperty('--font-qr',qr);else root.style.removeProperty('--font-qr');if(this.nav){for(const b of this.nav.querySelectorAll('[data-view]')){const label=VIEWS.find(v=>v[0]===b.dataset.view)?.[2];if(!label)continue;const text=t(label,language);b.setAttribute('aria-label',text);const span=b.querySelector('.nav-text');if(span)span.textContent=text;}}const current=VIEWS.find(v=>v[0]===this.state.state.view);if(current)document.title=`${t(current[2],language)} · BTX Atlas`;}
 savePreferences(){this.preferences.language=typeof this.preferences.language==='string'&&(CATALOG_LANGS.includes(this.preferences.language)||this.preferences.language==='en')?this.preferences.language:'en';this.preferences.fontMoney=fontFamily(this.preferences.fontMoney);this.preferences.fontQr=fontFamily(this.preferences.fontQr);try{localStorage.setItem('atlas.preferences.v1',JSON.stringify(this.preferences));}catch{toast('Preferences could not be saved','warning');}this.applyPeerStripes();this.applyPresentation();}
 event(kind,message){this.events.push({time:new Date().toISOString(),kind,message:String(message).slice(0,512)});}
 navigate(view,options={}){if(!VIEWS.some(v=>v[0]===view))return;this.cleanup();this.cleanup=()=>{};this.state.update({view});for(const b of this.nav.querySelectorAll('[data-view]')){const active=b.dataset.view===view;b.classList.toggle('active',active);if(active)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current');}
  let content;if(!this.bridge.connected&&view!=='settings'&&view!=='tools'&&view!=='neuronlab')content=this.welcome();else if(view==='network')content=networkView(this);else if(view==='atlas')content=atlasView(this);else if(view==='models')content=modelsView(this);else if(view==='swapnet')content=swapnetView(this);else if(view==='wallet')content=walletView(this,options);else if(view==='work')content=workView(this);else if(view==='research')content=researchView(this);else if(view==='neuronlab')content=neuronLabView(this);else if(view==='settings')content=settingsView(this);else if(view==='activity')content=activityView(this);else if(view==='tools')content=toolsView(this);else content=observationView(this,view);
  this.workspace.replaceChildren(content);this.workspace.scrollTop=0;document.title=`${t(VIEWS.find(x=>x[0]===view)[2],this.preferences.language)} · BTX Atlas`;this.status();
 }
 welcome(){const root=el('section',{class:'welcome'},el('div',{class:'eyebrow'},'BTX peer network'),el('h1',{},'The node is the network.'),el('p',{},'Atlas is the interface to this BTX node: the money peers it talks to, the model peers it observes, and the wallet that spends only after a separate native review.'),el('div',{class:'row'},button('Connect to a local BTX node',()=>this.connectDialog(),'primary'),!isNative&&button('Explore synthetic demo',()=>{this.state.update({sources:this.bridge.demo()});this.lastObserved=Date.now();this.navigate('network');this.poller.start();},'',{id:'demo-start'})),el('div',{class:'metrics'},metric('Network','This node','Money and models share the peer network'),metric('Authority','btxd','Keys, consensus, and model authority stay in the node'),metric('Assistant','Local only','A model cannot approve a spend or a peer change')));
  root.append(el('div',{class:'panel'},note(isNative?'Connect with a native-selected RPC cookie. The source candidate has not yet passed release qualification.':'This browser preview has no RPC transport and cannot access a wallet. The demo is explicit synthetic data, never a live fallback.','warning'),el('p',{},'No observations are available until you connect. The application will not invent peers, model quality, compute capacity, or payment liquidity.')));return root;
 }
 connectDialog(){const endpoint=el('input',{value:this.preferences.endpoint,placeholder:'127.0.0.1:RPC_PORT',spellcheck:false}),error=el('div');const d=dialog('Connect to your BTX node',el('div',{class:'surface-stack'},note('Use the RPC port configured in btx.conf. A native file dialog selects the cookie; it never enters this page.'),field('Loopback endpoint',endpoint),error),{actions:[{label:'Choose cookie and connect',kind:'primary',action:async close=>{try{await this.connect(endpoint.value);close();}catch(e){error.replaceChildren(note(e.message,'danger'));}}}]});}
 async connect(endpoint){
  this.poller.stop();
  await this.bridge.connect(endpoint);
  this.preferences.endpoint=endpoint;
  this.savePreferences();
  this.trafficBaseline=null;
  this.mempoolSamples=[];
  this.lastMempoolObservation=null;
  this.state.update({sources:{},wallet:null});
  await this.bridge.discover().catch(e=>this.event('method_discovery',e.message));
  await this.refresh(()=>true);
  this.navigate('network');
  this.poller.start();
 }
 async refresh(live){if(!this.bridge.connected)return;const generation=++this.sequence,epoch=this.bridge.epoch;const results=await boundedMap(READS,2,async method=>{try{return{method,envelope:await this.bridge.read(method)};}catch(e){return{method,envelope:{ok:false,error:e.code||'UNAVAILABLE',message:e.message,observed_at:Date.now()}};}});if(!this.alive||!live()||epoch!==this.bridge.epoch||generation!==this.sequence)return;const sources=Object.fromEntries(results.map(x=>[x.method,x.envelope]));this.state.update({sources});this.lastObserved=Date.now();this.status();if(isNative){const links=await this.bridge.invoke('atlas_pending_links').catch(()=>[]);for(const link of links)this.openResource(link);}}
 refreshSoon(){if(this.bridge.connected)this.refresh(()=>this.alive).catch(e=>this.event('refresh_error',e.message));}
 openAssistant(model=null){if(this.assistantElement){this.assistantElement.remove();this.assistantElement=null;}assistant(this,model);}
 inspectOperation(method){operationDialog(this,method);}
 focus(id){this.navigate('atlas');const n=buildGraph(this.state.state.sources).nodes.find(n=>n.id===id);if(n)dialog(n.label,jsonView(n,{open:true}));else toast('Object is absent from the current observation scope','warning');}
 async exportGraph(){try{const graph=buildGraph(this.state.state.sources,{privacy:true});const redact=n=>({id:n.kind==='peer'?`peer-redacted-${n.label}`:n.id,label:n.label,kind:n.kind,state:n.state,source:n.source});const data={schema:'btx.atlas.export/1',synthetic:this.bridge.mode==='demo',scope:'partial local view',observed_at:this.lastObserved,nodes:graph.nodes.map(redact),note:'Peer endpoints, details and edges omitted from privacy-preserving export.'};await this.bridge.export(JSON.stringify(data,null,2),'atlas-observations.json');}catch(e){toast(e.message,'danger');}}
 openResource(value=''){
  const input=el('textarea',{rows:3,value,placeholder:'btx:// model resource or btx: payment URI',spellcheck:false}),preview=el('div');
  let previewedModelUri=null;
  input.addEventListener('input',()=>{
   if(previewedModelUri===null||input.value.trim()===previewedModelUri)return;
   previewedModelUri=null;
   preview.replaceChildren();
  });
  const parse=button('Parse locally',()=>{
   previewedModelUri=null;
   try{
    const r=parseBTXUri(input.value.trim());
    preview.replaceChildren(jsonView(r,{open:true}));
    if(r.kind==='model'){
     previewedModelUri=r.uri;
     preview.append(button('Ask native node to validate resource',()=>{
      if(previewedModelUri===r.uri&&input.value.trim()===r.uri)operationDialog(this,'openbtxuri',[r.uri]);
     }));
    }else if(r.kind==='peer')preview.append(note('This names a peer. Opening it does not connect.'),button('Review addnode',()=>operationDialog(this,'addnode',[r.endpoint,'onetry'])));
    else if(r.kind==='payment')preview.append(button('Copy into unsigned payment draft',()=>{this.pendingPayment={address:r.address,amount:r.amount||''};this.navigate('wallet');toast('Payment parameters staged locally. Open Wallet → Send. No payment executed.');}));
   }catch(e){preview.replaceChildren(note(e.message,'danger'));}
  });
  dialog('Preview BTX resource',el('div',{class:'surface-stack'},note('Opening a URI never starts inference, joins a swarm, mines, or spends.'),input,parse,preview));
 }
 launchNode(){const chain=el('select',{},...['main','test','signet','regtest'].map(x=>el('option',{value:x,selected:x==='regtest'},x)));dialog('Start the existing BTX daemon',el('div',{class:'surface-stack'},note('Select the chain, then select the executable and data directory in native dialogs. Atlas does not add a swarm daemon.'),chain),{actions:[{label:'Review native launch',kind:'warning',action:async()=>{try{const r=await this.bridge.invoke('atlas_launch',{chain:chain.value});toast(`Started process ${r.pid}; readiness is not yet observed.`);}catch(e){toast(e.message,'danger');}}}]});}
 commandPalette(){const search=el('input',{type:'search',placeholder:'Workspace, native method, or model…','aria-label':'Command search'}),results=el('div',{class:'command-list'});const d=dialog('Navigate & inspect',el('div',{},search,results));const render=()=>{results.replaceChildren();for(const i of paletteEntries(VIEWS,OPERATIONS,search.value))results.append(button(i.title,()=>{d.close();if(i.kind==='view')this.navigate(i.view);else if(i.kind==='send')this.navigate('wallet',{tab:'Send'});else operationDialog(this,i.method);},'subtle'));};search.addEventListener('input',render);search.addEventListener('keydown',e=>{if(e.key==='Enter')results.querySelector('button')?.click();});render();search.focus();}
 surfaceLibrary(){const list=el('div',{class:'surface-stack'}),editor=el('textarea',{rows:9,class:'mono',spellcheck:false,placeholder:'Paste a btx.atlas.surface/1 JSON document'}),out=el('div');const refresh=()=>{list.replaceChildren(...loadSurfaces().map(s=>el('section',{class:'panel'},el('h3',{},`${s.doc.title} / r${s.doc.revision}`),el('small',{class:'mono'},s.digest),el('div',{class:'row'},button('Preview',()=>out.replaceChildren(renderSurface(s.doc,this.state.state.sources,v=>this.navigate(v),id=>this.focus(id)))),button('Load revision',()=>{editor.value=JSON.stringify(s.doc,null,2);}),button('Remove',()=>{deleteSurface(s.doc.id,s.doc.revision);refresh();})))));};refresh();dialog('Read-only interface surfaces',el('div',{class:'surface-stack'},note('A model may propose these bounded documents. They cannot submit RPCs, change policy, execute scripts, or spend.'),list,editor,el('div',{class:'row'},button('Validate and preview',()=>{try{const doc=validateSurface(plainNumbers(parseJsonExact(editor.value)));out.replaceChildren(renderSurface(doc,this.state.state.sources,v=>this.navigate(v),id=>this.focus(id)));}catch(e){out.replaceChildren(note(e.message,'danger'));}}),button('Save reviewed revision',async()=>{try{await saveSurface(validateSurface(plainNumbers(parseJsonExact(editor.value))));refresh();toast('Read-only surface revision saved');}catch(e){toast(e.message,'danger');}})),out,note('An OpenUI program is a view of this node and cannot spend or change peers.'),openuiSection(this)));}
 dispose(){this.alive=false;this.sequence++;this.poller.stop();this.cleanup();this.assistantElement?.remove();}
}
window.addEventListener('unhandledrejection',event=>{toast(event.reason?.message||'An operation did not complete','danger');});
const application=new Application();
// A tiny diagnostic surface; no RPC credentials, native API handles or authority tokens.
Object.defineProperty(window,'atlasDiagnostics',{get:()=>({view:application.state.state.view,mode:application.bridge.mode,listeners:application.state.listenerCount,render:application.renderStats,events:application.events.values().length})});
