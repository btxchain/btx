import {el,button,field,heading,note,badge,table,dialog,jsonView,humanBytes,toast,metric} from '../components/ui.js';
import {sourceRows} from '../core/graph.js';
import {presentObservation} from '../core/observe.js';
import {operationDialog,operationWorkbench} from './operations.js';
import {modelPanels} from './model-panels.js';
import {modelNodeStatus,modelRecordRows} from '../core/model-status.js';
export function refreshDownloadsOnObservation(selected,change){
 return selected==='Downloads'&&!!change&&typeof change==='object'&&Object.prototype.hasOwnProperty.call(change,'sources');
}
const nativeRecord=new WeakMap();
// Native listmodels reports size as bytes, format under share, and served bytes as useful_bytes_served.
function catalogueRow(record){
 if(!record||typeof record!=='object')return record;
 const row={...record,
  format:record.format??(record.share?.format||undefined),
  size_bytes:record.size_bytes??record.bytes,
  served_bytes:record.served_bytes??record.useful_bytes_served};
 nativeRecord.set(row,record);
 return row;
}
export function modelsView(app){
 const root=el('div',{class:'page'},heading('Models','Acquire, preserve, inspect and run verified local models. Downloads are not execution grants.'));
 const query=el('input',{type:'search',placeholder:'Search locally known models…','aria-label':'Model search'}),scope=el('select',{},el('option',{value:'LOCAL'},'Local catalogue'),el('option',{value:'NETWORK'},'Network search — explicit disclosure')),results=el('div'),tabs=el('nav',{class:'tabs'});let selected='Catalogue',transferPaint=0;
 const names=['Catalogue','Downloads','Shared','Collections','Preservation','Peers','Identity','Capabilities'];
 function transferView(envelope){
  const showTransfer=row=>{
   const detail=el('div',{},jsonView(row,{open:true}));
   if(typeof row.job_id==='string'&&row.job_id.trim()){
    detail.append(button('Inspect native job',()=>operationDialog(app,'getmodeljob',[row.job_id])),
     button('Cancel job — native review',()=>operationDialog(app,'cancelmodeljob',[row.job_id])));
   }else{
    detail.append(note('This model has no native transfer job.'));
   }
   dialog('Transfer',detail);
  };
  return [table(sourceRows(envelope),['name','state','percent','bytes_per_sec','eta_s','job_id'],{onSelect:showTransfer}),note('Cancelling a UI wait is not cancellation of a native transfer. Use the explicit job operation.')];
 }
 let viewPaint=0,cataloguePanel=null,sharedPanel=null;
 const current=ticket=>nodeAlive&&ticket===viewPaint;
 function paintInventory(panel,envelope){
  const {inventory,status}=panel;
  const failed=envelope?.ok===false;
  const message=failed?(envelope.message||'The local catalogue is unavailable.'):envelope==null?'Waiting for the local catalogue…':'';
  const rows=message?[]:panel.selectRows(envelope);
  const renderedRows=JSON.stringify(rows);
  if(renderedRows!==panel.renderedRows){
   inventory.setRows(rows);
   panel.renderedRows=renderedRows;
  }
  status.replaceChildren(...(message?[note(message,failed?'danger':'')]:[]));
  inventory.hidden=message!=='';
 }
 async function loadInventory(panel,ticket){
  const cached=app.state.state.sources?.listmodels;
  paintInventory(panel,cached);
  if(cached!=null)return;
  let envelope;
  try{envelope=await app.bridge.read('listmodels');}
  catch(e){envelope={ok:false,message:e.message};}
  if(current(ticket))paintInventory(panel,envelope);
 }
 const coverageNote=()=>note('Search coverage is partial. Availability advertisements do not prove byte verification or runtime permission.');
 const modelTable=(rows,rowKey)=>table(rows,[{key:'name',label:'Model'},{key:'format',label:'Format'},{key:'size_bytes',label:'Size',render:v=>humanBytes(v)},{key:'bytes_verified',label:'Verified bytes'},{key:'incomplete',label:'Incomplete'},'model_id'],{onSelect:m=>modelDetails(app,m),rowKey});
 const renderRows=data=>{
  const rows=Array.isArray(data?.results)?data.results:sourceRows(data);
  results.replaceChildren(coverageNote(),modelTable(rows));
 };
 const search=button('Search',async()=>{
  cataloguePanel=null;
  const ticket=++viewPaint;
  const epoch=app.bridge.epoch;
  search.disabled=true;
  try{
   const params=[{text:query.value,scope:scope.value,limit:100}];
   let reply;
   if(scope.value==='NETWORK'){
    const prepared=await app.bridge.prepare('searchmodels',params);
    if(!current(ticket)||app.bridge.epoch!==epoch){try{await app.bridge.cancel?.(prepared.id);}catch{}return;}
    reply=await app.bridge.execute(prepared.id);
   }else{
    reply=await app.bridge.read('searchmodels',params);
   }
   if(current(ticket)&&app.bridge.epoch===epoch)renderRows(reply.result);
  }catch(e){
   if(current(ticket)&&app.bridge.epoch===epoch)results.replaceChildren(note(e.message,'danger'));
  }finally{
   search.disabled=false;
  }
 },'primary');
 const bar=el('div',{class:'row'},query,scope,search,button('Import / host',()=>operationDialog(app,'hostmodel')),button('Open model link',()=>app.openResource()));
 const discovery=el('div',{class:'row'},button('Directory',()=>operationDialog(app,'getmodeldirectory')),button('Browse',()=>operationDialog(app,'browsemodels')),button('Trending',()=>operationDialog(app,'gettrendingmodels')),button('New',()=>operationDialog(app,'getnewmodels')),button('Similar',()=>operationDialog(app,'getsimilarmodels')),button('Search index',()=>operationDialog(app,'listmodelsearchrecords')),button('LAN discovery',()=>operationDialog(app,'getmodellandiscovery')));
 async function show(){const viewTicket=++viewPaint;cataloguePanel=sharedPanel=null;[...tabs.children].forEach(b=>b.classList.toggle('active',b.dataset.tab===selected));bar.hidden=discovery.hidden=selected!=='Catalogue';results.replaceChildren();try{
  switch(selected){
   case 'Catalogue':{
    const inventory=modelTable([],row=>row.artifact_id||row.model_id),status=el('div');
    cataloguePanel={inventory,status,selectRows:envelope=>sourceRows(envelope).map(catalogueRow)};
    results.append(coverageNote(),status,inventory);
    await loadInventory(cataloguePanel,viewTicket);
    break;
   }
   case 'Downloads':{const ticket=++transferPaint;const r=await app.bridge.read('getmodeltransfers');if(nodeAlive&&ticket===transferPaint&&selected==='Downloads')results.replaceChildren(...transferView(r));break;}
   case 'Shared':{
    const inventory=table([],['name','model_id','state','ratio','served_bytes'],{onSelect:m=>modelDetails(app,m)});
    const status=el('div');
    sharedPanel={inventory,status,selectRows:envelope=>sourceRows(envelope).filter(row=>row.seeded===true||row.pinned===true||row.state==='SEEDING').map(catalogueRow)};
    results.append(status,inventory,operationButtons(app,['hostmodel','seedmodel','unseedmodel','unhostmodel','getmodelsharecard','exportmodellink']));
    await loadInventory(sharedPanel,viewTicket);
    break;
   }
   case 'Collections':{const workbench=operationWorkbench(app,{groups:['Models'],title:'Collections and directory operations'});results.append(operationButtons(app,['subscribemodelcollection','subscribemodelpolicy','joinmodelcircle','leavemodelcircle']),el('details',{},el('summary',{},'Collection operations'),workbench));break;}
   case 'Preservation':{const result=(await app.bridge.read('getmodelpolicy')).result;if(!current(viewTicket))break;const shown=presentObservation('getmodelpolicy',result),parts=[];if(shown.metrics.length)parts.push(el('div',{class:'metrics'},...shown.metrics.map(item=>metric(item.label,item.value))));if(shown.columns.length)parts.push(table(shown.rows,shown.columns));results.append(...parts,jsonView(result,{open:false,title:'Native record'}),operationButtons(app,['setmodelpolicy','seedmodel','unseedmodel','removemodel']),note('Automatic spend remains zero. A larger storage or propagation grant is an independent native policy change.'));break;}
   case 'Peers':{const r=await app.bridge.read('getmodelpeers');if(!current(viewTicket))break;results.append(...recordObservation(modelRecordRows(r&&r.result),['address','endpoint','id','peer','direction','state','version','name'],r,'Native model peer observations'),operationButtons(app,['addmodelnode','importmodelcontacts','exportmodelcontacts','importmodeltrust']));break;}
   case 'Identity':{const r=await app.bridge.read('listmodelidentities');if(!current(viewTicket))break;results.append(...recordObservation(modelRecordRows(r&&r.result),['id','name','purpose','state','fingerprint'],r,'Model identities — not wallet keys'),operationButtons(app,['createmodelidentity','listmodelrules','setmodelrule','removemodelrule','delegatemodelservice','revokemodelservice']));break;}
   case 'Capabilities':results.append(modelPanels(app),el('details',{},el('summary',{},'Open generic template'),operationWorkbench(app,{groups:['Capabilities','Compute'],title:'Capabilities and Compute templates'})),note('Installed, available, admitted, executing, and qualified are distinct states. Missing methods remain unavailable.'));break;
  }
 }catch(e){if(current(viewTicket))results.append(note(e.message,'danger'));}}
 for(const name of names)tabs.append(button(name,()=>{selected=name;show();},'',{dataset:{tab:name}}));
 const nodeFacts=el('div');
 let initialHostProfile=null,hostProfileObserved=false,nodeAlive=true;
 function paintNode(){
  const sources=app.state.state.sources||{};
  const setup=sources.getsetupstatus?sources.getsetupstatus.result??null:null;
  // Even a failed poll supersedes the initial direct read.
  if(Object.hasOwn(sources,'getmodelhostprofile'))hostProfileObserved=true;
  const profile=hostProfileObserved?sources.getmodelhostprofile:initialHostProfile;
  const status=modelNodeStatus(setup,profile?.ok===false?null:profile?.result??null);
  nodeFacts.replaceChildren(...status.lines.map(text=>el('p',{},text)),el('p',{},`automatic_spend_atoms: ${status.spend}`));
 }
 paintNode();
 async function paintDownloads(){
  if(!nodeAlive)return;
  const ticket=++transferPaint;
  try{
   let envelope=app.state.state.sources?.getmodeltransfers;
   if(envelope==null)envelope=await app.bridge.read('getmodeltransfers');
   if(!nodeAlive||ticket!==transferPaint||selected!=='Downloads')return;
   results.replaceChildren(...transferView(envelope));
  }catch(e){
   if(!nodeAlive||ticket!==transferPaint||selected!=='Downloads')return;
   results.replaceChildren(note(e.message,'danger'));
  }
 }
 const stopStatus=app.state.subscribe((state,change)=>{
  if(!nodeAlive)return;
  paintNode();
  if(refreshDownloadsOnObservation(selected,change))paintDownloads();
  const panel=cataloguePanel||sharedPanel;
  if(panel&&change&&Object.prototype.hasOwnProperty.call(change,'sources')){
   ++viewPaint;
   paintInventory(panel,state.sources?.listmodels);
  }
 });
 const earlierCleanup=app.cleanup;
 app.cleanup=()=>{nodeAlive=false;stopStatus();if(typeof earlierCleanup==='function')earlierCleanup();};
 const bridge=app.bridge;
 if(!hostProfileObserved&&bridge&&bridge.mode!=='disconnected'&&bridge.connected===true&&typeof bridge.read==='function'){
  try{
   Promise.resolve(bridge.read('getmodelhostprofile')).then(envelope=>{
    if(!nodeAlive||hostProfileObserved)return;
    initialHostProfile=envelope;
    paintNode();
   }).catch(()=>{});
  }catch{/* disconnected bridge refused the read */}}
 const nodePanel=el('section',{class:'panel'},el('h2',{},'This node on the model network'),note('This page does not fetch a model or spend.'),nodeFacts,operationButtons(app,['showmodel','getmodelwatchstatus','getmodelpolicy']));
 root.append(nodePanel,tabs,bar,discovery,results);show();return root;
}
function recordColumns(rows,preferred){
 const chosen=preferred.filter(key=>Object.prototype.hasOwnProperty.call(rows[0],key));
 if(chosen.length)return chosen;
 const key=Object.keys(rows[0])[0];
 return [key||preferred[0]];
}
function recordObservation(rows,preferred,envelope,title){
 const view=rows.length?table(rows,recordColumns(rows,preferred)):note('No rows in this observation.');
 return [view,el('details',{},el('summary',{},'Native record'),jsonView(envelope,{open:true,title}))];
}
export function operationButtons(app,methods){return el('div',{class:'actions'},...methods.map(m=>button(m,()=>operationDialog(app,m),'',{disabled:app.bridge.supported(m)===false})));}
export function modelDetails(app,m){m=nativeRecord.get(m)??m;const id=m.model_id||m.id||m.uri||m.share?.uri;if(!id)return;const body=el('div',{class:'surface-stack'},badge(m.bytes_verified===true&&m.incomplete===false?'Verified local bytes':'Verification incomplete / unknown'),note('Byte verification is not quality evaluation, software admission or permission to execute.'),jsonView(m,{open:true}),el('div',{class:'actions'},...['showmodel','getmodel','getmodelavailability','getmodelproviders','getmodelpeercount','getmodeldirectoryentry','getmodelsearchrecord','getmodelsharecard','loadmodel','generatemodel','unloadmodel'].map(method=>button(method,()=>operationDialog(app,method,[id])))),button('Configure local assistant',()=>app.openAssistant(id),'primary'));dialog(m.name||String(id).slice(0,64),body);}
