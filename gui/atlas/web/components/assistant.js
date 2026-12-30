import {el,button,field,note,badge,toast,dialog,jsonView} from './ui.js';
import {sourceRows} from '../core/graph.js';
import {validateSurface} from '../core/surface.js';
import {renderSurface,saveSurface} from './surfaces.js';
import {extractOpenUIFence,parseOpenUI,OPENUI_SCHEMA} from '../core/openui.js';
import {renderOpenUI,runProgram,saveOpenUI} from './openui-panel.js';
export function assistant(app,requestedModel=null){
 const root=el('aside',{class:'assistant','aria-label':'Local BTX assistant'}),select=el('select',{'aria-label':'Verified local assistant model'}),status=el('div'),sessionStatus=el('div'),thread=el('div',{class:'thread',role:'log','aria-live':'polite'}),input=el('textarea',{rows:3,placeholder:'Ask about this node, models, or observed activity…',maxlength:8192,'aria-label':'Question for the local model'});let disposed=false,busy=false,sessionPending=false,session;
 const close=()=>{disposed=true;root.remove();app.assistantElement=null;};
 root.append(el('header',{},el('strong',{},'Local assistant'),badge('No cloud'),button('×',close,'icon',{'aria-label':'Close assistant'})));
 const models=sourceRows(app.state.state.sources.listmodels).filter(m=>m.bytes_verified===true&&m.incomplete===false);
 const choices=models.map(m=>{
  const id=m.model_id||m.id||m.uri||m.share?.uri;
  return [id,m.name||String(id).slice(0,40)];
 });
 const names=new Map(choices);
 const modelName=id=>names.get(id)||id||'Unknown model';
 select.append(el('option',{value:''},'Choose a verified, complete local model'),...choices.map(([id,name])=>
  el('option',{value:id,selected:id===requestedModel},name)));
 const submit=el('button',{type:'submit',class:'button primary'},'Ask locally');
 const grant=button('Authorize local session',()=>{
  if(!select.value){status.replaceChildren(note('Select a verified local model','danger'));return;}
  updateSession('grant',{model:select.value});
 },'primary');
 const revoke=button('Revoke',()=>updateSession('revoke'),'warning');
 root.append(el('section',{class:'setup'},note('Runs the selected model through this node. No wallet or shell tools. Model recommendations are not native evidence.'),select,el('div',{class:'row'},grant,revoke),sessionStatus,status),thread);

 function currentModel(){
  return session?.remaining>0&&session.expires_at_ms>Date.now()?session.model:null;
 }
 function canAsk(){
  const model=currentModel();
  return !busy&&!sessionPending&&!!model&&model===select.value;
 }
 function paintSession(){
  const active=currentModel();
  let summary='No active local session.';
  if(active)summary=`Active model: ${modelName(active)} · ${session.remaining} questions remaining · expires ${new Date(session.expires_at_ms).toLocaleTimeString()}`;
  else if(session===undefined)summary=sessionPending?'Checking the local session…':'Local session status unavailable.';
  sessionStatus.replaceChildren(note(summary));
  if(active&&select.value&&active!==select.value)sessionStatus.append(note('Authorize a local session for the selected model before asking.'));
  if(active)sessionStatus.setAttribute('title',active);
  else sessionStatus.removeAttribute('title');
  submit.disabled=!canAsk();
  grant.disabled=revoke.disabled=sessionPending;
 }
 async function updateSession(action,args){
  if(sessionPending)return;
  sessionPending=true;
  paintSession();
  try{
   const result=await app.bridge.agent(action,args);
   if(disposed)return;
   session=action==='revoke'?null:result;
   if(action==='status'&&!select.value&&names.has(currentModel()))select.value=currentModel();
   status.replaceChildren(...(action==='revoke'?[note('Future turns revoked. Already running native generation may continue.')]:[]));
  }catch(error){
   if(!disposed)status.replaceChildren(note(error.message,'danger'));
  }finally{
   sessionPending=false;
   if(!disposed)paintSession();
  }
 }
 select.addEventListener('change',paintSession);
 const form=el('form',{},input,el('div',{class:'actions'},el('small',{},'Prompt stays on this node'),submit));
 form.addEventListener('submit',async e=>{e.preventDefault();if(!canAsk()||!input.value.trim())return;const question=input.value,askedSession=session;input.value='';busy=true;paintSession();const user=el('div',{class:'message user'},question),answer=el('div',{class:'message'},'Waiting for native local generation…');thread.append(user,answer);while(thread.children.length>32)thread.firstChild.remove();thread.scrollTop=thread.scrollHeight;
  try{const reply=await app.bridge.agent('ask',{question});if(disposed)return;if(session===askedSession)session={...session,remaining:reply.remaining};answer.replaceChildren(document.createTextNode(reply.text),el('span',{class:'meta',title:reply.model},`LOCAL · ${modelName(reply.model)} · ${[...reply.reads,`${reply.remaining} questions remain`].join(' · ')}`));
   if(reply.surface){try{const doc=validateSurface(reply.surface);answer.append(button('Preview proposed read-only view',()=>dialog('Model-proposed interface',el('div',{class:'surface-stack'},renderSurface(doc,app.state.state.sources,v=>app.navigate(v),id=>app.focus(id)),button('Save this exact revision',async()=>{try{const d=await saveSurface(doc);toast(`Saved read-only surface ${d.slice(0,12)}`);}catch(e){toast(e.message,'danger');}})))));}catch(err){answer.append(note(`Surface refused: ${err.message}`,'warning'));}}
   try{const openuiProgram=extractOpenUIFence(reply.text);if(typeof openuiProgram==='string'){parseOpenUI(openuiProgram);answer.append(button('Preview OpenUI program',async()=>{try{dialog('OpenUI program',renderOpenUI(await runProgram(app,openuiProgram),{onNavigate:v=>app.navigate(v),onFocus:id=>app.focus(id)}));}catch(err){toast(err.message,'danger');}}),button('Save this program',()=>{try{saveOpenUI({schema:OPENUI_SCHEMA,title:'Local model',program:openuiProgram});toast('OpenUI program saved');}catch(err){toast(err.message,'danger');}}));}}catch(err){answer.append(note('OpenUI program refused: '+err.message,'warning'));}
   if(reply.suggestions?.length)answer.append(note('Suggested method names only. No arguments or approvals were accepted from the model.'),...reply.suggestions.map(m=>button(`Inspect ${m}`,()=>app.inspectOperation(m),'subtle')));
  }catch(error){if(!disposed){
   if(session===askedSession&&error.code==='AGENT_CONSENT')session=null;
   answer.replaceChildren(note(`${error.code||'ASSISTANT'} · ${error.message}. No cloud fallback was used.`,'danger'));
  }}finally{busy=false;if(!disposed){paintSession();thread.scrollTop=thread.scrollHeight;}}
 });
 root.append(form);
 document.body.append(root);
 app.assistantElement=root;
 updateSession('status');
 input.focus();
 return root;
}
