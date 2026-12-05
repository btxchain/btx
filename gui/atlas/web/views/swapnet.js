import {el,button,heading,note,metric,jsonView} from '../components/ui.js';
import {presentObservation} from '../core/observe.js';
import {operationDialog} from './operations.js';
import {swapnetWorkspace} from './swapnet-workspace.js';

const STATUS=['getswapnetworkinfo','getswapbootstrapinfo','getswapdirectory','getswappairreference','getswapvalidationinfo','getswaphealth','listswapassets','getswapcapabilities','getswapmode','getswapreadiness','getsharedp2pinfo'];
const LOOKUP=['listswaps','listswapproviders','searchswaps','listswapmarkets','getswaprouteinfo','getswapevents','listswapmandates','getswaprecoveryinfo','listswappublicoffers','getswapauthinfo','inspectswapinvite'];
const REVIEW=['requestswapquote','acceptswapquote','cancelswap','refundswap','resumeswap','bumpswapfee','createswapmandate','revokeswapmandate','publishswapprovider','withdrawswapprovider','setswapmarket','setswapassetpolicy','getswapwalletinfo','exportswaprecovery','setswapmode','publishswapoffer','withdrawswapoffer','requestpublicswapquote','previewswap','confirmswap','createswapinvite','connectswapinvite','exportswapreceipt','verifyswapreceipt','setswapexecutionpolicy','getswapexecutionpolicy','setupswapbitcoin','setswapmarkets','getswapmakercapacity'];

export function swapnetView(app){
 const root=el('div',{class:'page'},heading('SwapNet','Route, bootstrap, and health from this node. A quote, accept, refund, fee bump, mandate, or recovery export opens native review. Atlas does not spend.'));
 const host=el('div',{class:'surface-stack'});
 const refresh=button('Refresh',()=>load(),'primary');
 let active=true;
 async function load(){
  if(!active)return;
  const epoch=app.bridge.epoch;
  const current=()=>active&&app.bridge.epoch===epoch;
  refresh.disabled=true;
  const pending=note('Reading this node…');
  host.replaceChildren(pending);
  try{
   for(const method of STATUS){
    const box=el('section',{class:'panel'});
    try{
     const envelope=await app.bridge.read(method,[]);
     if(!current())return;
     const result=envelope&&Object.prototype.hasOwnProperty.call(envelope,'result')?envelope.result:envelope;
     const shown=presentObservation(method,result);
     box.append(el('div',{class:'row'},el('h2',{},shown.title),el('small',{class:'mono'},method)));
     if(shown.metrics.length)box.append(el('div',{class:'metrics'},...shown.metrics.map(item=>metric(item.label,item.value))));
     box.append(jsonView(result,{open:false,title:'Native record'}));
    }catch(e){
     if(!current())return;
     box.append(el('h2',{},method),note(e.message,'warning'));
    }
    host.append(box);
   }
   pending.remove();
   host.append(note('automatic_spend_atoms stays 0. source_version and client_version are not release qualification. Awaiting a compatible peer is a reported state. No hub is compiled in.'));
  }finally{if(active)refresh.disabled=false;}
 }
 root.append(el('div',{class:'row'},refresh),host,el('h2',{},'Look up'),el('div',{class:'actions'},...LOOKUP.map(method=>button(method,()=>operationDialog(app,method)))),el('h2',{},'Native review'),note('These change a route, a mandate, or funds. The form is prepared for review. It is not sent from this page.'),el('div',{class:'actions'},...REVIEW.map(method=>button(method,()=>operationDialog(app,method)))));
 load();
 const workspace=swapnetWorkspace(app),earlierCleanup=app.cleanup;
 app.cleanup=()=>{active=false;workspace.dispose();if(typeof earlierCleanup==='function')earlierCleanup();};
 root.append(workspace);
 return root;
}
