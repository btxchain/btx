#!/usr/bin/env python3
"""Exercise real disposable BTX/BTC/EVM nodes through the market application.

This is NOT a simulated-chain test. A prepared local lab config identifies real
RPCs, configured assets and neutral mining addresses. All BTX/BTC chains must say
regtest; EVM must be chain 31337. The runner refuses missing native build evidence.
It never turns a skipped/rejected case into PASS and never launches cloud jobs.
"""
from __future__ import annotations
import argparse,base64,datetime,hashlib,http.client,inspect,json,os,secrets,shutil,socket,subprocess,sys,time
from decimal import Decimal
from pathlib import Path
from urllib.parse import urlsplit,quote
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from swapnet.public_market import MAX_OFFERS
from swapnet.market_application import Application as MarketApplication

class RPC:
 def __init__(self,cfg):
  self.cfg=cfg;self.url=urlsplit(cfg['url'])
  if self.url.scheme!='http' or self.url.hostname not in ('127.0.0.1','::1','localhost') or self.url.username or self.url.query or self.url.fragment:
   raise ValueError('Qualification RPC must be uncredentialed loopback HTTP.')
 def call(self,method,params=None,wallet=None):
  cookie=Path(self.cfg['cookie']).read_text().strip() if self.cfg.get('cookie') else self.cfg.get('auth','')
  headers={'Content-Type':'application/json'}
  if cookie:headers['Authorization']='Basic '+base64.b64encode(cookie.encode()).decode()
  path='/wallet/'+quote(wallet,safe='') if wallet else '/'
  conn=http.client.HTTPConnection(self.url.hostname,self.url.port,timeout=20)
  try:
   conn.request('POST',path,json.dumps({'jsonrpc':'2.0','id':1,'method':method,'params':params if params is not None else []}),headers)
   response=conn.getresponse();raw=response.read(4*1024*1024+1)
   if len(raw)>4*1024*1024:raise RuntimeError('Oversized RPC response')
   result=json.loads(raw,parse_float=Decimal)
   if result.get('error'):raise RuntimeError(method+': '+str(result['error']))
   return result['result']
  finally:conn.close()
 def market(self,method,request=None):return self.call(method,[request or {}],self.cfg['wallet'])

def sha(path):
 h=hashlib.sha256()
 with open(path,'rb') as f:
  for chunk in iter(lambda:f.read(1<<20),b''):h.update(chunk)
 return h.hexdigest()

def request_for(method,values):
 """Use the exact installed source signature; no guessed positional RPC contract."""
 fn=getattr(MarketApplication,'rpc_'+method,None)
 if fn is None:
  # These inherited methods have stable maintained contracts.
  return values
 out={}
 for name,p in inspect.signature(fn).parameters.items():
  if name in ('self','ctx'):continue
  if p.kind in (p.VAR_KEYWORD,p.VAR_POSITIONAL):raise RuntimeError('Qualification requires explicit method parameters')
  if name in values:out[name]=values[name]
  elif p.default is p.empty:raise RuntimeError('Lab template lacks required '+method+'.'+name)
 return out

def _shutdown_log(node):
 cookie = node.cfg.get('cookie') if isinstance(getattr(node, 'cfg', None), dict) else None
 if not cookie:
  return None, 0
 log = Path(cookie).parent / 'debug.log'
 try:
  return log, log.stat().st_size if log.is_file() else 0
 except OSError:
  return log, 0

def _datadir_lock_free(node, log, mark):
 """The .lock file remains after shutdown. btxd holds it with fcntl F_SETLK.

 On Linux, a BSD flock does not conflict with that record lock, so it cannot
 see the process that still owns the directory.
 """
 cookie = node.cfg.get('cookie') if isinstance(getattr(node, 'cfg', None), dict) else None
 if not cookie:
  return True
 lock = Path(cookie).parent / '.lock'
 try:
  import fcntl
 except ImportError:
  return _shutdown_logged(log, mark)
 if not lock.exists():
  return True
 try:
  fd = os.open(lock, os.O_RDWR)
 except FileNotFoundError:
  return True
 except OSError:
  return False
 try:
  try:
   # lockf is F_SETLK over the whole file, the same lock TryLock takes.
   fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
  except OSError:
   return False
  fcntl.lockf(fd, fcntl.LOCK_UN)
  return True
 finally:
  os.close(fd)

def _shutdown_logged(log, mark):
 if log is None or not log.is_file():
  return False
 try:
  with log.open('rb') as handle:
   handle.seek(mark)
   return b'Shutdown: done' in handle.read()
 except OSError:
  return False

def wait(fn,timeout=120,step=None):
 deadline=time.monotonic()+timeout;last=None
 while time.monotonic()<deadline:
  last=fn()
  if last:return last
  if step:step()
  time.sleep(.5)
 raise TimeoutError('Bounded native condition not reached; last='+repr(last))

def local_evm_chain(miner):
 """Accept anvil's default chain, or anvil started with another chain's ID.

 A BNB Smart Chain profile (chain 56) is qualified on anvil with --chain-id 56, because
 the chain ID is part of every signed transaction and of the asset ID. A public node
 reports its own client (for example reth-bsc or geth), never anvil.
 """
 if int(miner.call('eth_chainId'),16)==31337:return True
 return str(miner.call('web3_clientVersion')).startswith('anvil/')

REPORT_FILE = 'NATIVE_LIFECYCLE_REPORT.json'
EVENTS_FILE = 'events.json'

UNTESTED_GATES = ('refund_matrix', 'reorg_before_after_secret', 'exact_four_wallet_balance_reconciliation', 'cross_platform')

class Lab:
 def __init__(self,cfg,out):
  self.cfg=cfg;self.out=out;self.a=RPC(cfg['a']);self.b=RPC(cfg['b']);self.miners={k:RPC(v) for k,v in cfg['miners'].items()};self.events=[]
 def record(self,event,**values):
  self.events.append({'time':time.time(),'event':event,**values})
  (self.out/EVENTS_FILE).write_text(json.dumps(self.events,indent=2,default=str))
 def validate_case_plan(self):
  cases = self.cfg.get('cases')
  if not isinstance(cases, list) or not cases:
   raise ValueError('At least one qualification case is required')
  names = set(UNTESTED_GATES)
  for case in cases:
   if not isinstance(case, dict) or case.get('scenario', 'settle') not in ('settle', 'pause', 'restart'):
    raise ValueError('Unsupported qualification scenario')
   name = case.get('name')
   if not isinstance(name, str) or not name.strip() or name in names:
    raise ValueError('Qualification case needs a unique nonempty name outside reserved report gates')
   names.add(name)
   if case.get('scenario') == 'restart':
    for key in ('a', 'b'):
     self.restart_argv(key)

 def restart_argv(self, key, *, recheck_hash=False):
  commands = self.cfg.get('restart')
  argv = commands.get(key) if isinstance(commands, dict) else None
  if (not isinstance(argv, list) or not argv or not all(isinstance(arg, str) and '\x00' not in arg for arg in argv)
      or not argv[0]):
   raise ValueError(f'Restart case needs an executable local argv for {key}')
  executable = shutil.which(argv[0])
  if executable is None:
   raise ValueError(f'Restart case needs an executable local argv for {key}')
  build = self.cfg['candidate_build']
  binary = Path(build['btxd']).resolve()
  if Path(executable).resolve() != binary:
   raise ValueError(f'Restart executable for {key} must match candidate btxd')
  if recheck_hash and sha(binary) != build['sha256']:
   raise RuntimeError('Candidate binary hash mismatch')
  return [str(binary), *argv[1:]]

 def stop_node(self, node):
  log, mark = _shutdown_log(node)
  node.call('stop')
  def stopped():
   # The RPC port closes before the process releases its datadir flock.
   # A relaunch during that gap exits with "Cannot obtain a lock on directory".
   try:
    with socket.create_connection((node.url.hostname, node.url.port or 80), timeout=1):
     return False
   except ConnectionRefusedError:
    return _datadir_lock_free(node, log, mark)
  wait(stopped, 120)

 def start_node(self, node, key):
  launcher = subprocess.Popen(self.restart_argv(key, recheck_hash=True), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, start_new_session=True)
  def ready():
   code = launcher.poll()
   if code not in (None, 0):
    raise RuntimeError(f'Restart command for {key} exited with status {code}')
   try:
    return node.call('getblockchaininfo')['chain'] == 'regtest'
   except (OSError, RuntimeError, http.client.HTTPException):
    return False
  wait(ready, 120)

 def restart_node(self, node, key):
  self.restart_argv(key, recheck_hash=True)
  self.stop_node(node)
  self.start_node(node, key)

 def preflight(self):
  self.validate_case_plan()
  build=self.cfg['candidate_build'];binary=Path(build['btxd'])
  binary_sha = sha(binary)
  if binary_sha!=build['sha256']:raise RuntimeError('Candidate binary hash mismatch')
  if not build.get('source_manifest_sha256') or not build.get('build_receipt'):raise RuntimeError('Exact candidate source/build receipt required')
  receipt = Path(build['build_receipt'])
  if not receipt.is_file():raise RuntimeError('Build receipt not present')
  receipt_sha = sha(receipt)
  # Older or manually prepared lab configs may carry an opaque, unpinned receipt.
  if 'build_receipt_sha256' in build and receipt_sha != build['build_receipt_sha256']:
   raise RuntimeError('Build receipt hash mismatch')
  identity = {
   'binary_sha256': binary_sha,
   'build_receipt_sha256': receipt_sha,
   'harness_script_sha256': sha(Path(__file__)),
  }
  participants = [('a', self.a), ('b', self.b)]
  for _, node in participants:
   if node.call('getblockchaininfo')['chain']!='regtest':raise RuntimeError('Refusing non-regtest BTX')
   if node.market('getswapnetworkinfo')['automatic_spend_atoms']!='0':raise RuntimeError('Unexpected implicit-spend status')
  for family,miner in self.miners.items():
   if family=='evm':
    if not local_evm_chain(miner):raise RuntimeError('Refusing non-local EVM chain')
   elif miner.call('getblockchaininfo')['chain']!='regtest':raise RuntimeError('Refusing non-regtest mining client')
  for name, node in participants:
   node.market('setswapmode',{'mode':'maker'})
   self.record('native_identity',node=name,network=node.market('getswapnetworkinfo'),build_sha256=sha(binary))
  self.record('preflight_passed')
  return identity
 # SwapNet plans a UTXO chain with its target spacing (UTXODriver.clock in
 # swapnet/drivers.py: 600 s for BTC, 150 s for LTC, 90 s for BTX). Mining the chains
 # at the same rate runs a BTC long leg out about 6.7 times faster than planned, so the
 # responder correctly refuses to fund (UNSAFE_TIMEOUT) and the trade ends in a
 # refund. Each step stands for one BTX block; a BTC or LTC block is mined each time
 # that simulated time crosses its spacing. An EVM leg is planned by block timestamp, so
 # its clock moves by the same 90 s per step (12 s per step ran it 7.5 times slower
 # than the BTX leg, and a BTX/EVM responder refused to fund).
 SPACING={'btx':90,'btc':600,'ltc':150}
 def step(self):
  self.elapsed=getattr(self,'elapsed',0)+self.SPACING['btx']
  for family,miner in self.miners.items():
   if family=='evm':
    miner.call('evm_increaseTime',[self.SPACING['btx']]);miner.call('evm_mine',[])
   else:
    spacing=self.SPACING[family]
    due=self.elapsed//spacing-(self.elapsed-self.SPACING['btx'])//spacing
    if not due:continue
    cfg=self.cfg['miners'][family]
    miner.call('generatetoaddress',[due,cfg['address']],cfg.get('wallet'))
 def maker(self,node,case):
  auth=node.market('getswapauthinfo')
  mandate={'principal':auth['principal'],'asset':case['buy_asset'],'max_total_atoms':case['maker_budget_atoms'],
   'max_trade_atoms':case['maker_budget_atoms'],'max_fee_atoms':case['maker_max_local_fee_atoms'],'expires_at':int(time.time())+86400,'nonce':secrets.token_hex(32)}
  mid=node.market('createswapmandate',{'mandate':mandate})['mandate_id']
  policy={'market':{'sell_asset':case['sell_asset'],'buy_asset':case['buy_asset'],'numerator':case['numerator'],'denominator':case['denominator'],
   'maker_fee_atoms':case['maker_fee_atoms'],'max_receive_network_fee_atoms':case['receive_fee_cap_atoms'],
   'max_input_atoms':case['sell_atoms'],'expires_at':int(time.time())+3600},'mandate_id':mid,
   'max_local_fee_atoms':case['maker_max_local_fee_atoms'],'refund_fee_atoms':case['maker_refund_fee_atoms'],'claim_fee_atoms':case['maker_claim_fee_atoms']}
  node.market('setswapmarket',policy)
  return policy
 def quote(self,a,b,case,public):
  policy=self.maker(b,case)
  if not public:
   requested=a.market('requestswapquote',{k:case[k] for k in ('sell_asset','buy_asset','sell_atoms')})
  else:
   # Optional explicit per-source template is checked against the implemented signature.
   template={**case.get('public_publish',{}),'sell_asset':case['sell_asset'],'buy_asset':case['buy_asset'],
    'sizes':[case['sell_atoms']],'sell_sizes':[case['sell_atoms']],'kind':'firm','ttl':300,'ttl_seconds':300,'slots':1}
   published=b.market('publishswapoffer',request_for('publishswapoffer',template))
   expected = published['offer']
   deadline = time.monotonic() + 60
   def observed():
    cursor = ''
    page_size = 100
    for _ in range((MAX_OFFERS + page_size - 1) // page_size):
     if time.monotonic() >= deadline:
      raise TimeoutError('Timed out reading the published offer')
     page = a.market('listswappublicoffers', {'sell_asset': case['sell_asset'],
                                             'buy_asset': case['buy_asset'], 'after': cursor, 'limit': page_size})
     for offer in page['offers']:
      if offer == expected:
       return offer['body']
     next_cursor = page['next_cursor']
     if not next_cursor:
      break
     if next_cursor <= cursor:
      raise RuntimeError('Public offer catalog cursor did not advance')
     cursor = next_cursor
    return None
   body=wait(observed,60,self.step)
   values={'provider':body['provider'],'offer_id':body['offer_id'],'sequence':body['sequence'],'tier':0,'tier_index':0,'sell_atoms':case['sell_atoms']}
   requested=a.market('requestpublicswapquote',request_for('requestpublicswapquote',values))
   self.record('public_offer_observed',body=body,published=published)
  rid=requested['request_id']
  def available():
   result=a.market('getswapquotes',{'request_id':rid})
   if result.get('declined'):raise RuntimeError('Maker refusal: '+repr(result['declined']))
   return result.get('quotes',[None])[0] if result.get('quotes') else None
  return wait(available,60,self.step)
 def start(self,case,public):
  a,b=(self.b,self.a) if case.get('reverse_nodes') else (self.a,self.b)
  quote=self.quote(a,b,case,public)
  values={'quote_id':quote['id'],'max_local_fee_atoms':case['taker_max_local_fee_atoms'],'refund_fee_atoms':case['taker_refund_fee_atoms'],
   'claim_fee_atoms':case['receive_fee_cap_atoms'],'min_receive_atoms':quote['minimum_receive_atoms']}
  before=a.market('listswaps',{})
  preview=a.market('previewswap',request_for('previewswap',values))
  if a.market('listswaps',{})!=before:raise AssertionError('Preview changed financial sessions')
  preview_id=preview['preview_id'];started=a.market('confirmswap',{'preview_id':preview_id});sid=started['swap_id']
  retry=a.market('confirmswap',{'preview_id':preview_id})
  if retry['swap_id']!=sid:raise AssertionError('Confirm retry started another swap')
  self.record('trade_started',case=case['name'],swap_id=sid,quote=quote,preview=preview)
  return a,b,sid
 def settled(self,a,b,sid):
  left=a.market('getswap',{'swap_id':sid});right=b.market('getswap',{'swap_id':sid})
  if left['stage'] in ('refunded','rejected','cancelled') or right['stage'] in ('refunded','rejected','cancelled'):
   raise AssertionError('Unexpected terminal state '+repr((left,right)))
  return (left,right) if left['stage']==right['stage']=='complete' else None
 def funding_record(self,node,sid):
  operations=node.market('listswapoperations',{'swap_id':sid})['operations']
  funds=[op for op in operations if op['kind']=='fund']
  if len(funds)!=1:raise AssertionError('Expected exactly one original funding operation per party')
  return operations,funds[0]
 def run_case(self,case):
  a,b,sid=self.start(case,case.get('public',True))
  scenario=case.get('scenario','settle')
  def funded():
   state=a.market('getswap',{'swap_id':sid});return state if state.get('funding_broadcast') else None
  wait(funded,180,self.step)
  original_funding=None
  if scenario=='pause':
   a.market('setswapmode',{'mode':'recovery'});b.market('setswapmode',{'mode':'recovery'})
  elif scenario=='restart':
   _,funding=self.funding_record(a,sid)
   original_funding={key:funding[key] for key in ('id','asset','txid')}
   self.record('funding_before_restart',case=case['name'],swap_id=sid,funding=original_funding)
   for node,key in ((a,'a' if a is self.a else 'b'),(b,'a' if b is self.a else 'b')):
    self.restart_node(node, key)
  elif scenario!='settle':raise ValueError('Unsupported scenario; do not silently label refund/reorg as settled')
  left,right=wait(lambda:self.settled(a,b,sid),600,self.step)
  for label,node in [('initiator',a),('responder',b)]:
   operations,funding=self.funding_record(node,sid)
   self.record('native_operations',case=case['name'],role=label,operations=operations)
   if (label=='initiator' and original_funding is not None
       and any(funding[key]!=value for key,value in original_funding.items())):
    raise AssertionError('Initiator funding operation changed after restart')
  exported=a.market('exportswapreceipt',{'swap_id':sid})
  self.record('settled',case=case['name'],initiator=left,responder=right,receipt=exported)
  return {'status':'PASS','swap_id':sid,'evidence':'Actual node settlement states and original funding operation records; balance/reorg qualification remains separately required.'}

def qualify(cfg, output):
 report={'schema_version':1,'tests':{},'complete':False,'production_authorized':False,'test_driver':'real local RPC; no mocked chain substitution'}
 try:
  lab=Lab(cfg,output)
  report['candidate_build'] = lab.preflight()
  previous_scenario = None
  for index, case in enumerate(cfg['cases']):
   try:
    if previous_scenario == 'pause':
     for node in (lab.a, lab.b):
      node.market('setswapmode', {'mode': 'maker'})
     lab.record('lab_maker_mode_restored', case=case['name'])
    report['tests'][case['name']] = lab.run_case(case)
    previous_scenario = case.get('scenario', 'settle')
   except Exception as e:
    report['tests'][case['name']] = {'status': 'FAIL', 'error': str(e)}
    for remaining in cfg['cases'][index + 1:]:
     report['tests'][remaining['name']] = {
      'status': 'NOT_RUN',
      'reason': f"Qualification stopped after case {case['name']} failed.",
     }
    break
 except Exception as e:report['preflight']={'status':'FAIL','error':str(e)}
 for name in UNTESTED_GATES:
  report['tests'][name]={'status':'NOT_RUN','reason':'This script does not establish this gate; no success is inferred from settlement.'}
 (output/REPORT_FILE).write_text(json.dumps(report,indent=2,default=str))
 print(json.dumps(report,indent=2,default=str));return 2
def main():
 p = argparse.ArgumentParser()
 p.add_argument('--lab', type=Path, required=True)
 p.add_argument('--output', type=Path, required=True, help='Fresh results directory for this attempt')
 a = p.parse_args()
 cfg = json.loads(a.lab.read_text())
 a.output.mkdir(parents=True, exist_ok=True)
 marker = a.output / '.qualification-in-progress'
 try:
  marker.touch(exist_ok=False)
 except FileExistsError:
  p.error('Qualification output is already reserved. Choose a fresh --output directory.')
 try:
  for name in (REPORT_FILE, EVENTS_FILE):
   result = a.output / name
   if result.exists() or result.is_symlink():
    p.error(f'Qualification output already contains {name}. Choose a fresh --output directory.')
  return qualify(cfg, a.output)
 finally:
  marker.unlink()

if __name__=='__main__':raise SystemExit(main())
