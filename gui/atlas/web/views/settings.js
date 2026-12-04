import {el,button,heading,field,note,jsonView,toast,dialog} from '../components/ui.js';
import {NODE_SETTINGS} from '../core/settings-catalog.js';
import {CATALOG_LANGS,t,fontFamily} from '../core/i18n.js';
import {aboutFacts,txExplorerTemplate} from '../core/qt-surface.js';
export function settingsView(app){
 const root=el('div',{class:'page'},heading('Settings & security','Separate local presentation preferences, native node configuration and agent authority.'));
 const privacy=el('input',{type:'checkbox',checked:app.state.state.privacy}),unit=el('select',{},...['BTX','mBTX','atoms'].map(x=>el('option',{value:x,selected:app.preferences.unit===x},x)));
 function setPrivacy(checked){app.preferences.privacy=!!checked;privacy.checked=app.preferences.privacy;app.state.update({privacy:app.preferences.privacy});app.savePreferences();}
 function setUnit(value){if(!['BTX','mBTX','atoms'].includes(value))return;app.preferences.unit=value;unit.value=value;app.savePreferences();}
 privacy.addEventListener('change',()=>setPrivacy(privacy.checked));
 unit.addEventListener('change',()=>setUnit(unit.value));
 const poll=el('select',{},...[5,10,30].map(x=>el('option',{value:String(x),selected:app.preferences.pollSeconds===x},`${x} seconds`)));poll.addEventListener('change',()=>{app.preferences.pollSeconds=Number(poll.value);app.poller.interval=Number(poll.value)*1000;app.savePreferences();});
 function clientBool(key,fallback){if(typeof app.preferences[key]!=='boolean')app.preferences[key]=fallback;return el('input',{type:'checkbox',checked:app.preferences[key],onChange:e=>{app.preferences[key]=e.target.checked;app.savePreferences();}});}
 const displayAddresses=clientBool('displayAddresses',true),coinControl=clientBool('coinControl',true),subtractFee=clientBool('subtractFee',false),peerStripes=clientBool('peerStripes',false);
 const langCode=app.preferences.language;
 const families=['system-ui','ui-sans-serif','ui-serif','ui-monospace','sans-serif','serif','monospace'].filter(name=>fontFamily(name)===name);
 const fontSelect=current=>el('select',{},el('option',{value:'',selected:current===''},'System default'),...families.map(name=>el('option',{value:name,selected:current===name},name)));
 const languageSelect=el('select',{},...CATALOG_LANGS.map(code=>el('option',{value:code,selected:langCode===code},code)));
 const moneyFont=fontSelect(app.preferences.fontMoney),qrFont=fontSelect(app.preferences.fontQr);
 const showTray=el('input',{type:'checkbox'}),minimizeClose=el('input',{type:'checkbox'}),desktopNote=el('div');
 languageSelect.addEventListener('change',()=>{const code=languageSelect.value;if(!(CATALOG_LANGS.includes(code)||code==='en'))return;app.preferences.language=code;app.savePreferences();app.navigate('settings');});
 function bindFont(select,key){select.addEventListener('change',()=>{const next=fontFamily(select.value);app.preferences[key]=next;select.value=next;app.savePreferences();});}
 bindFont(moneyFont,'fontMoney');bindFont(qrFont,'fontQr');
 let desktopGeneration=0;
 async function loadDesktop(){const generation=++desktopGeneration;try{const status=await app.bridge.invoke('atlas_desktop',{action:'window_status'});if(generation!==desktopGeneration)return;if(status&&typeof status.show_tray==='boolean')showTray.checked=status.show_tray;if(status&&typeof status.minimize_on_close==='boolean')minimizeClose.checked=status.minimize_on_close;}catch{if(generation!==desktopGeneration)return;showTray.checked=false;minimizeClose.checked=false;desktopNote.replaceChildren(note('The desktop host is unavailable.'));}}
 function bindToggle(box,onAction,offAction){box.addEventListener('change',async()=>{const want=box.checked;desktopGeneration++;try{await app.bridge.invoke('atlas_desktop',{action:want?onAction:offAction});desktopNote.replaceChildren();}catch(e){box.checked=!want;desktopNote.replaceChildren(note(e.message||String(e),'danger'));}});}
 bindToggle(showTray,'show_tray_on','show_tray_off');bindToggle(minimizeClose,'minimize_on_close_on','minimize_on_close_off');loadDesktop();
 const hideTray=button('Hide to tray',async()=>{try{await app.bridge.invoke('atlas_desktop',{action:'hide'});desktopNote.replaceChildren();}catch(e){desktopNote.replaceChildren(note(e.message||String(e),'danger'));}});
 root.append(el('section',{class:'panel'},el('h2',{},'Presentation'),el('div',{class:'fields'},field('Privacy masking',privacy,'Wallet and peer data are omitted from assistant context regardless of this visual setting.'),field('Display denomination',unit,'Exact integer-atom conversion; no floating-point money.'),field('Observation cadence',poll,'Only bounded, nonoverlapping reads. Hidden windows stop polling.'),field(t('Display addresses',langCode),displayAddresses,'Qt DisplayAddresses.'),field(t('Coin control',langCode),coinControl,'Qt CoinControlFeatures.'),field(t('Subtract fee by default',langCode),subtractFee,'Qt SubFeeFromAmount. The send review still checks a single recipient.'),field(t('Peer stripes',langCode),peerStripes,'Qt PeersTabAlternatingRowColors.'),field(t('Language',langCode),languageSelect,'Shipped catalog. Strings without a copied Qt translation stay English.'),field(t('Money font',langCode),moneyFont,'Qt FontForMoney. Empty keeps the current money font.'),field(t('QR font',langCode),qrFont,'Qt FontForQRCodes. Empty keeps the current font.'),field(t('Show tray icon',langCode),showTray,'Qt ShowTrayIcon. The desktop host applies this.'),field(t('Minimize on close',langCode),minimizeClose,'Qt MinimizeOnClose. The desktop host applies this.')),el('div',{class:'row'},hideTray),desktopNote,note('Accessibility follows system font scaling and reduced motion. Generated panels use native semantic components, not executable HTML.')));
 const endpoint=el('input',{placeholder:'127.0.0.1:RPC_PORT',value:app.preferences.endpoint||'',spellcheck:false});root.append(el('section',{class:'panel'},el('h2',{},'Native connection'),field('Literal loopback IP and RPC port',endpoint,'Authentication cookies are selected by an OS file dialog and stay out of the WebView and model context.'),button('Connect using native cookie picker',async()=>{try{await app.connect(endpoint.value);}catch(e){toast(e.message,'danger');}},'primary'),button('Launch a trusted btxd executable',()=>app.launchNode()),note('No remote RPC, DNS resolution, redirects, browser RPC bridge, cloud account, or external LLM endpoint is enabled. GUI exit does not kill btxd.')));
 let snapshot=null;
 let hasConfigFile=false;
 let configGeneration=0;
 const section=el('select',{'aria-label':'Configuration section'},
  ...['','main','test','testnet4','signet','regtest'].map(x=>el('option',{value:x},x||'Global section')));
 const form=el('div',{class:'settings-list'}),result=el('div');
 const filter=el('input',{type:'search',placeholder:'Filter native settings…'});
 const inputs=new Map();

 function clearConfig(){
  snapshot=null;
  form.replaceChildren();
  inputs.clear();
 }
 function populate(s){
  if(s.section!==section.value)throw Error('The returned configuration section does not match the selection.');
  clearConfig();
  snapshot=s;
  for(const spec of NODE_SETTINGS){
   const input=el('input',{value:s.values[spec.key]??'',placeholder:'Not set in this file/section',spellcheck:false});
   const wrap=field(spec.key,input,spec.sensitive_execution?'Executable-path setting: native code may execute this path.':'Node restart required. Command-line precedence remains native.');
   wrap.dataset.key=spec.key;
   inputs.set(spec.key,input);
   form.append(wrap);
  }
  filter.dispatchEvent(new Event('input'));
  result.replaceChildren(note(`Loaded digest ${s.hash}. This is the selected file, not a claim about effective command-line settings.`));
 }

 async function loadConfig(action){
  const requested=section.value;
  const generation=++configGeneration;
  const picking=action==='open';
  if(picking){
   open.disabled=true;
   section.disabled=true;
  }else{
   clearConfig();
   if(!hasConfigFile){
    result.replaceChildren(note('Open a configuration file to load this section.'));
    return;
   }
   result.replaceChildren(note('Reading the selected configuration section.'));
  }
  apply.disabled=true;
  try{
   const loaded=await app.bridge.config(action,requested);
   if(picking)hasConfigFile=true;
   if(generation===configGeneration)populate(loaded);
  }catch(e){
   if(generation===configGeneration)result.replaceChildren(note(e.message,'danger'));
  }finally{
   if(picking){
    open.disabled=false;
    section.disabled=false;
   }
   if(generation===configGeneration)apply.disabled=snapshot?.section!==section.value;
  }
 }

 filter.addEventListener('input',()=>{for(const node of form.children)node.hidden=!node.dataset.key.includes(filter.value.toLowerCase());});
 const open=button('Open node configuration',()=>loadConfig('open'));
 const apply=button('Review changed values natively',async()=>{
  if(apply.disabled||!snapshot||snapshot.section!==section.value)return;
  const {section:loadedSection,hash}=snapshot;
  const values={};
  for(const[k,input]of inputs)if(input.value!==(snapshot.values[k]??''))values[k]=input.value;
  if(!Object.keys(values).length){
   result.replaceChildren(note('No edits to apply','danger'));
   return;
  }
  open.disabled=section.disabled=apply.disabled=true;
  try{
   populate(await app.bridge.config('apply',loadedSection,{expected_hash:hash,section:loadedSection,values}));
  }catch(e){
   result.replaceChildren(note(e.message,'danger'));
  }finally{
   open.disabled=section.disabled=false;
   apply.disabled=snapshot?.section!==section.value;
  }
 },'warning',{disabled:true});
 section.addEventListener('change',()=>loadConfig('read'));
 root.append(el('section',{class:'panel'},el('h2',{},'Native node policy'),note('Only reviewed keys can be edited. File digests detect concurrent changes. Credential keys are neither projected nor editable here. Writing a file is not applying a running-node setting.'),el('div',{class:'row'},section,open,apply),filter,form,result));
 const desktopState=el('div');root.append(el('section',{class:'panel'},el('h2',{},'Desktop integration'),note('Login launch starts only Atlas. It never starts mining, grants compute, or unlocks a wallet.'),el('div',{class:'row'},...['status','enable_autostart','disable_autostart'].map(action=>button(action.replaceAll('_',' '),async()=>{try{desktopState.replaceChildren(jsonView(await app.bridge.invoke('atlas_desktop',{action}),{open:true}));}catch(e){desktopState.replaceChildren(note(e.message,'danger'));}}))),desktopState));
 root.append(el('section',{class:'panel'},el('h2',{},'Security boundaries'),jsonView({model_authority:'No wallet, shell, filesystem, credentials, or mutation tools',native_approval:'Immutable request + independent OS confirmation + connection/genesis binding',unknown_outcomes:'Never automatically retried',local_model_session:'32 questions / 1 hour / 2 generations per turn',native_build_status:'Not qualified by the source package',same_user_compromise:'Outside the claimed isolation boundary',generated_views:'Bounded read-only AST; no HTML/JS execution',release_gate:'All platform, wallet, update, accessibility and parity tests must pass before retiring Qt'},{open:true,title:'Explicit assurance boundaries'}),button('Revoke local assistant grant',async()=>{try{await app.bridge.agent('revoke');toast('Future local assistant turns revoked.');}catch(e){toast(e.message,'danger');}},'warning')));
 const facts=aboutFacts(),helpOut=el('div'),templateNote=el('div');
 const template=el('input',{value:typeof app.preferences.txExplorer==='string'?app.preferences.txExplorer:'',spellcheck:false,autocomplete:'off'});
 template.addEventListener('change',()=>{
  const raw=template.value,next=txExplorerTemplate(raw);
  if(raw!==''&&next===''){templateNote.replaceChildren(note('The transaction link template was not kept.','danger'));template.value=txExplorerTemplate(typeof app.preferences.txExplorer==='string'?app.preferences.txExplorer:'');return;}
  app.preferences.txExplorer=next;app.savePreferences();template.value=next;templateNote.replaceChildren();
 });
 const readHelp=button('Read node RPC help',async()=>{
   try {
     const reply=await app.bridge.read('help');
     if(typeof reply?.result!=='string')throw Error('RPC help text is unavailable.');
     helpOut.replaceChildren();
     dialog(reply.synthetic?'Demo RPC help':'Node RPC help',jsonView(reply.result,{open:true,title:'RPC commands'}));
   } catch(e) {
     helpOut.replaceChildren(note(e.message||String(e),'danger'));
   }
 });
 root.append(el('section',{class:'panel'},el('h2',{},'About this interface'),el('div',{class:'fields'},...[['Name',facts.name],['Role',facts.role],['Qualification',facts.qualification],['Spends',facts.spends]].map(([label,value])=>el('p',{},el('span',{},label),': ',value))),note('The Qt client remains available until the native gates are run.'),el('div',{class:'row'},readHelp),helpOut,field('Transaction link template',template,'It is local to Atlas, replaces %s with a transaction id, and is not a node setting.'),templateNote,note('First run. The data directory and RPC cookie are chosen in the native dialogs. Atlas does not create a chain and does not migrate a wallet by copying files.')));
 return root;
}
