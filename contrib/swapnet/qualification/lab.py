#!/usr/bin/env python3
"""Build a disposable regtest lab for the native market runner, so that a pair can be
checked by someone who did not write it.

  lab.py up --pair btc|ltc|bsc|eth --dir DIR    start the nodes, fund them, write DIR/lab.json
  live_market.py --lab DIR/lab.json --output DIR/results
  lab.py refund --dir DIR [--output RESULTS]    both legs funded, the initiator stops, both refund
  lab.py balances --dir DIR                     EVM pairs: value in and out of the HTLC from receipts
  lab.py down --dir DIR                         stop every node of the lab

Two btxd nodes (A takes, B makes) and one node of the other chain run on loopback, regtest
or anvil only. Nothing here touches a public network or real funds. Standard library only.
"""
from __future__ import annotations
import argparse,hashlib,json,os,shutil,signal,socket,subprocess,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent));sys.path.insert(0,str(HERE))
from swapnet.deployment import CONTRACT,INIT_HASH,PROXY,PROXY_RUNTIME,RUNTIME_HASH,SALT
from swapnet.evm import keccak256
import live_market

MATMUL=['-regtestmatmulbindingheight=2147483647','-regtestmatmulproductdigestheight=2147483647',
        '-regtestmatmulv4height=2147483647','-regtestmatmulrequireproductpayload=0']
# Foreign amounts in the other chain's atoms; BTX amounts in BTX atoms. One case sells 0.5 coin for 5 BTX.
PAIRS={
 'btc':{'family':'btc','coin':10**8,'chain_id':0},
 'ltc':{'family':'ltc','coin':10**8,'chain_id':0},
 'bsc':{'family':'evm','coin':10**18,'chain_id':56},
 'eth':{'family':'evm','coin':10**18,'chain_id':31337},
}

def require_available_ports(port_map):
    # Anvil has no P2P listener, and the foreign UTXO node starts with -listen=0.
    for role in ('a_rpc', 'a_p2p', 'b_rpc', 'b_p2p', 'x_rpc'):
        port = port_map[role]
        if not 1 <= port <= 65535:
            raise SystemExit(f'Invalid lab port {role} ({port}). Choose another --port-base.')
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                if os.name != 'nt':
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                probe.bind(('127.0.0.1', port))
        except OSError as error:
            raise SystemExit(f'Cannot bind lab port {role} (127.0.0.1:{port}): {error}. '
                             'Choose another --port-base.') from error

def ports(base):
    return {'a_rpc':base+10,'a_p2p':base+11,'b_rpc':base+20,'b_p2p':base+21,'x_rpc':base+30,'x_p2p':base+31}

def btxd_argv(btxd,datadir,rpc,p2p,peer,wallet=False,*,modelnet):
    argv=[str(btxd),'-regtest','-datadir='+str(datadir),'-rpcport=%d'%rpc,'-port=%d'%p2p,'-bind=127.0.0.1',
          '-rpcbind=127.0.0.1','-rpcallowip=127.0.0.1','-addnode=127.0.0.1:%d'%peer,'-dnsseed=0','-autoupdate=0',
          '-txindex=1','-fallbackfee=0.0002',*MATMUL,'-daemon']
    if modelnet:argv.append('-modelnet=0')
    return argv+(['-wallet=w'] if wallet else [])

def fees(pair,taker_sells_foreign):
    """Fee caps per side in that side's atoms. An EVM funder holds its refund cap back from its
    budget, so its max_local must exceed its refund cap."""
    evm=PAIRS[pair]['family']=='evm'
    foreign_cap=str(PAIRS[pair]['coin']//100) if evm else '100000'
    foreign_local=str(3*int(foreign_cap)) if evm else foreign_cap
    btx_cap,btx_local='1000000','1000000'
    if taker_sells_foreign:
        return dict(taker_max_local_fee_atoms=foreign_local,taker_refund_fee_atoms=foreign_cap,receive_fee_cap_atoms=btx_cap,
                    maker_max_local_fee_atoms=btx_local,maker_refund_fee_atoms=btx_cap,maker_claim_fee_atoms=foreign_cap)
    return dict(taker_max_local_fee_atoms=btx_local,taker_refund_fee_atoms=btx_cap,receive_fee_cap_atoms=foreign_cap,
                maker_max_local_fee_atoms=foreign_local,maker_refund_fee_atoms=foreign_cap,maker_claim_fee_atoms=btx_cap)

def cases(pair,foreign,btx):
    coin=PAIRS[pair]['coin'];half=str(coin//2)
    sell=dict(name=pair+'_to_btx_settle',sell_asset=foreign,buy_asset=btx,sell_atoms=half,
              numerator=str(10*10**8),denominator=str(coin),maker_fee_atoms='0',maker_budget_atoms=str(20*10**8),
              public=False,scenario='settle',**fees(pair,True))
    buy=dict(name='btx_to_'+pair+'_settle',sell_asset=btx,buy_asset=foreign,sell_atoms=str(5*10**8),
             numerator=str(coin),denominator=str(10*10**8),maker_fee_atoms='0',maker_budget_atoms=str(2*coin),
             public=False,scenario='settle',**fees(pair,False))
    return [sell,buy,dict(sell,name=pair+'_to_btx_restart_both',scenario='restart'),
            dict(sell,name=pair+'_to_btx_public_offer',public=True)]

def lab_config(pair,directory,btxd,foreign_genesis,btx_genesis,miners,build,port_base,*,modelnet):
    """The runner's lab.json. miners: {'btx':{address,wallet}, '<family>':{...}}."""
    directory=Path(directory);p=ports(port_base);family=PAIRS[pair]['family']
    foreign='%s:%s:%d:native'%(family,foreign_genesis,PAIRS[pair]['chain_id'])
    btx='btx:%s:0:native'%btx_genesis
    node=lambda n,port:{'url':'http://127.0.0.1:%d'%port,'cookie':str(directory/n/'regtest'/'.cookie'),'wallet':'w'}
    foreign_miner={'url':'http://127.0.0.1:%d'%p['x_rpc']}
    if family!='evm':
        foreign_miner.update(cookie=str(directory/'x'/'regtest'/'.cookie'),**miners[family])
    return {'a':node('a',p['a_rpc']),'b':node('b',p['b_rpc']),
            'miners':{family:foreign_miner,'btx':dict(node('a',p['a_rpc']),**miners['btx'])},
            'candidate_build':build,
            'restart':{'a':btxd_argv(btxd,directory/'a',p['a_rpc'],p['a_p2p'],p['b_p2p'],True,modelnet=modelnet),
                       'b':btxd_argv(btxd,directory/'b',p['b_rpc'],p['b_p2p'],p['a_p2p'],True,modelnet=modelnet)},
            'cases':cases(pair,foreign,btx),'pair':pair,'port_base':port_base}

# ------------------------------------------------------------------ processes

def wait_rpc(rpc,method='getblockchaininfo',timeout=120,params=None):
    end=time.monotonic()+timeout;last=None
    while time.monotonic()<end:
        try:return rpc.call(method,params or [])
        except Exception as e:last=e;time.sleep(1)
    raise RuntimeError('No RPC answer from %s: %s'%(rpc.cfg['url'],last))

def run(argv):
    r=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    if r.returncode:raise RuntimeError('%s failed: %s'%(argv[0],r.stdout.strip()[-400:]))
    return r.stdout

def supports_modelnet(btxd):
    # Builds without ModelNet reject the option instead of ignoring it.
    options = (line.split(maxsplit=1) for line in run([str(btxd), '-help']).splitlines())
    return any(parts and parts[0] == '-modelnet' for parts in options)


def build_evidence(btxd,directory):
    """The runner refuses to start without the candidate binary hash and a build receipt."""
    digest=hashlib.sha256(Path(btxd).read_bytes()).hexdigest()
    root=HERE.parents[2]
    try:
        head=run(['git','-C',str(root),'rev-parse','HEAD']).strip()
        dirty=run(['git','-C',str(root),'status','--porcelain']).strip()
        source=hashlib.sha256((head+'\n'+run(['git','-C',str(root),'diff','HEAD'])).encode()).hexdigest()
    except Exception:
        head,dirty,source='unknown','',hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    receipt={'btxd':str(btxd),'btxd_sha256':digest,'source_head':head,'source_dirty':bool(dirty),
             'source_manifest_sha256':source,'python':sys.version.split()[0],'platform':sys.platform}
    path=Path(directory)/'build_receipt.json'
    receipt_bytes=json.dumps(receipt,indent=1).encode('utf-8')
    path.write_bytes(receipt_bytes)
    return {'btxd':str(btxd),'sha256':digest,'source_manifest_sha256':source,'build_receipt':str(path),
            'build_receipt_sha256':hashlib.sha256(receipt_bytes).hexdigest()}

def start_btx(args,d,p,*,modelnet):
    for n,rpc,p2p,peer in (('a',p['a_rpc'],p['a_p2p'],p['b_p2p']),('b',p['b_rpc'],p['b_p2p'],p['a_p2p'])):
        (d/n).mkdir(parents=True,exist_ok=True);run(btxd_argv(args.btxd,d/n,rpc,p2p,peer,modelnet=modelnet))
    a=live_market.RPC({'url':'http://127.0.0.1:%d'%p['a_rpc'],'cookie':str(d/'a/regtest/.cookie')})
    b=live_market.RPC({'url':'http://127.0.0.1:%d'%p['b_rpc'],'cookie':str(d/'b/regtest/.cookie')})
    for node in (a,b):wait_rpc(node)
    for node in (a,b):node.call('createwallet',['w'])
    aa=a.call('getnewaddress',[],'w');ab=b.call('getnewaddress',[],'w')
    a.call('generatetoaddress',[60,aa],'w');a.call('generatetoaddress',[60,ab],'w');a.call('generatetoaddress',[110,aa],'w')
    end=time.monotonic()+60
    while b.call('getblockcount')!=a.call('getblockcount'):
        if time.monotonic()>end:raise RuntimeError('BTX nodes did not sync')
        time.sleep(1)
    return a,b,aa

def start_utxo(args,d,p,family):
    daemon,cli_name=(args.bitcoind,'bitcoin') if family=='btc' else (args.litecoind,'litecoin')
    (d/'x').mkdir(parents=True,exist_ok=True)
    run([str(daemon),'-regtest','-datadir=%s'%(d/'x'),'-rpcport=%d'%p['x_rpc'],'-port=%d'%p['x_p2p'],'-rpcbind=127.0.0.1',
         '-rpcallowip=127.0.0.1','-listen=0','-dnsseed=0','-txindex=1','-fallbackfee=0.0002','-daemon'])
    x=live_market.RPC({'url':'http://127.0.0.1:%d'%p['x_rpc'],'cookie':str(d/'x/regtest/.cookie')});wait_rpc(x)
    for w in ('miner','a_fund','b_fund'):x.call('createwallet',[w])
    for w in ('a_watch','b_watch'):x.call('createwallet',[w,True,True])  # no private keys, blank
    kind=[] if family=='btc' else ['','bech32']
    m=x.call('getnewaddress',kind,'miner');x.call('generatetoaddress',[120,m],'miner')
    for _ in range(3):
        for w in ('a_fund','b_fund'):x.call('sendtoaddress',[x.call('getnewaddress',kind,w),5],'miner')
    x.call('generatetoaddress',[15,m],'miner')
    if family=='ltc':
        # Litecoin regtest activates MWEB at height 432; its first block needs a peg-in.
        x.call('generatetoaddress',[431-x.call('getblockcount'),m],'miner')
        x.call('sendtoaddress',[x.call('getnewaddress',['','mweb'],'miner'),1],'miner')
        x.call('generatetoaddress',[6,m],'miner')
    return x,m

def policy_utxo(d,p,family,genesis,n):
    policy={'asset':'%s:%s:0:native'%(family,genesis),'rpc_url':'http://127.0.0.1:%d'%p['x_rpc'],
            'cookie_path':str(d/'x/regtest/.cookie'),'wallet':n+'_fund','watch_wallet':n+'_watch'}
    return {'policy':policy}

def htlc_init_code(args,d):
    """The pinned creation code, compiled from the tree with its own foundry.toml."""
    if args.init_hex:
        init=bytes.fromhex(Path(args.init_hex).read_text().strip().removeprefix('0x'))
    else:
        forge=shutil.which('forge',path=args.foundry) or shutil.which('forge')
        if not forge:raise RuntimeError('EVM pairs need forge (Foundry) or --init-hex with the creation code')
        work=d/'contract';work.mkdir(parents=True,exist_ok=True)
        source=HERE.parent/'contracts'
        shutil.copy(source/'SwapNetHTLC.sol',work);shutil.copy(source/'foundry.toml',work)
        toml=(work/'foundry.toml').read_text().replace('test = "test"','test = "none"');(work/'foundry.toml').write_text(toml)
        run([forge,'build','--root',str(work)])
        artifact=json.loads((work/'out/SwapNetHTLC.sol/SwapNetHTLC.json').read_text())
        init=bytes.fromhex(artifact['bytecode']['object'].removeprefix('0x'))
    if keccak256(init).hex()!=INIT_HASH:
        raise RuntimeError('Creation code hash %s is not the pinned %s'%(keccak256(init).hex(),INIT_HASH))
    return init

def start_evm(args,d,p,pair):
    anvil=shutil.which('anvil',path=args.foundry) or shutil.which('anvil')
    if not anvil:raise RuntimeError('EVM pairs need anvil (Foundry); pass --foundry DIR')
    init=htlc_init_code(args,d)
    chain=['--chain-id',str(PAIRS[pair]['chain_id'])]+(['--base-fee','0'] if pair=='bsc' else [])
    (d/'x').mkdir(parents=True,exist_ok=True)
    log=open(d/'x'/'anvil.log','w')
    proc=subprocess.Popen([anvil,'--host','127.0.0.1','--port',str(p['x_rpc']),*chain,'--slots-in-an-epoch','1'],
                          stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
    (d/'x'/'anvil.pid').write_text(str(proc.pid))
    x=live_market.RPC({'url':'http://127.0.0.1:%d'%p['x_rpc']});wait_rpc(x,'eth_chainId')
    sender=x.call('eth_accounts')[0]
    tx=x.call('eth_sendTransaction',[{'from':sender,'to':PROXY,'data':'0x'+SALT+init.hex()}])
    end=time.monotonic()+60;receipt=None
    while receipt is None and time.monotonic()<end:  # null until anvil has mined it
        receipt=x.call('eth_getTransactionReceipt',[tx]) or time.sleep(0.5)
    if not receipt or int(receipt['status'],16)!=1:raise RuntimeError('HTLC deployment failed: %s'%receipt)
    x.call('anvil_mine',['0x5'])
    code=lambda a:bytes.fromhex(x.call('eth_getCode',[a,'latest'])[2:])
    if keccak256(code(CONTRACT)).hex()!=RUNTIME_HASH or code(PROXY).hex()!=PROXY_RUNTIME:
        raise RuntimeError('Deployed code does not match the pinned runtime')
    manifest={'kind':'create2','transaction_id':tx,'creation_hash':INIT_HASH,'factory':PROXY,
              'factory_runtime_hash':keccak256(code(PROXY)).hex(),'salt':SALT}
    return x,manifest

def up(args):
    d=Path(args.dir).resolve()
    if d.exists() and any(d.iterdir()):raise SystemExit('%s is not empty; use a new directory or run down first'%d)
    require_available_ports(ports(args.port_base))
    if args.pair == 'btc':
        bitcoin = shutil.which(args.bitcoind)
        if bitcoin and Path(args.btxd).is_file() and Path(bitcoin).samefile(args.btxd):
            raise SystemExit('The selected bitcoind is btxd. Pass --bitcoind /path/to/Bitcoin-Core/bitcoind.')
    modelnet = supports_modelnet(args.btxd)
    d.mkdir(parents=True,exist_ok=True);p=ports(args.port_base);family=PAIRS[args.pair]['family']
    (d/'pair.json').write_text(json.dumps({'pair':args.pair,'port_base':args.port_base}))
    try:
        a,b,aa=start_btx(args,d,p,modelnet=modelnet);btx_genesis=a.call('getblockhash',[0])
        if family=='evm':
            x,manifest=start_evm(args,d,p,args.pair)
            genesis=x.call('eth_getBlockByNumber',['0x0',False])['hash'][2:]
            asset='evm:%s:%d:native'%(genesis,PAIRS[args.pair]['chain_id'])
            for node in (a,b):
                node.call('setswapassetpolicy',[{'policy':{'asset':asset,'rpc_url':'http://127.0.0.1:%d'%p['x_rpc'],
                          'contract':CONTRACT,'runtime_hash':RUNTIME_HASH,'deployment':manifest}}],'w')
                info=node.call('getswapwalletinfo',[{}],'w')
                account=next(e['address'] for e in info['foreign_accounts'] if e['asset']==asset)
                x.call('anvil_setBalance',[account,hex(100*PAIRS[args.pair]['coin'])])
            miners={'btx':{'address':aa,'wallet':'w'}}
        else:
            x,m=start_utxo(args,d,p,family);genesis=x.call('getblockhash',[0])
            for n,node in (('a',a),('b',b)):node.call('setswapassetpolicy',[policy_utxo(d,p,family,genesis,n)],'w')
            miners={'btx':{'address':aa,'wallet':'w'},family:{'address':m,'wallet':'miner'}}
        ready=[e for e in a.call('listswapassets',[{}],'w')['assets'] if e['ready']]
        if len(ready)!=2:raise RuntimeError('Assets not ready: %s'%ready)
        cfg=lab_config(args.pair,d,args.btxd,genesis,btx_genesis,miners,build_evidence(args.btxd,d),args.port_base,modelnet=modelnet)
        (d/'lab.json').write_text(json.dumps(cfg,indent=1))
    except BaseException:
        down(argparse.Namespace(dir=str(d),quiet=True));raise
    print('Lab ready: %s/lab.json (%s, ports %d-%d)'%(d,args.pair,args.port_base+10,args.port_base+31))
    print('Next: python3 %s --lab %s --output %s'%(HERE/'live_market.py',d/'lab.json',d/'results'))

def down(args):
    d=Path(args.dir).resolve()
    try:p=ports(json.loads((d/'pair.json').read_text())['port_base'])
    except OSError:raise SystemExit('No lab in %s'%d)
    for n,port in (('a',p['a_rpc']),('b',p['b_rpc']),('x',p['x_rpc'])):
        cookie=d/n/'regtest'/'.cookie'
        if cookie.exists():
            try:live_market.RPC({'url':'http://127.0.0.1:%d'%port,'cookie':str(cookie)}).call('stop')
            except Exception:pass
    pid=d/'x'/'anvil.pid'
    if pid.exists():
        try:os.kill(int(pid.read_text()),signal.SIGTERM)
        except ProcessLookupError:pass
        pid.unlink()
    cookies = {n: d/n/'regtest'/'.cookie' for n in ('a','b','x')}
    for cookie in cookies.values():  # a stopped daemon removes its cookie
        end=time.monotonic()+60
        while cookie.exists() and time.monotonic()<end:time.sleep(1)
    pending = [n for n, cookie in cookies.items() if cookie.exists()]
    if pending:
        print('Shutdown not confirmed for lab node(s): %s in %s' % (', '.join(pending), d), file=sys.stderr)
        return 1
    if not getattr(args,'quiet',False):print('Lab stopped: %s'%d)
    return 0

# ------------------------------------------------------------------ extra gates

def refund(args):
    """Both legs funded, then the initiator stops before revealing. The responder refunds after
    the short lock, the restarted initiator after the long lock, and the secret stays private."""
    d=Path(args.dir).resolve();cfg=json.loads((d/'lab.json').read_text())
    out=args.output if args.output is not None else d/'refund'
    try:
        out.mkdir(parents=True)
    except FileExistsError as error:
        raise SystemExit('Refund result destination already exists. Choose a fresh --output directory.') from error
    case=dict(cfg['cases'][0],name='refund_both_funded',scenario='settle');cfg['cases']=[case]
    lab=live_market.Lab(cfg,out)
    lab.restart_argv('a')
    lab.preflight()
    foreign=next(k for k in lab.miners if k!='btx')
    height=lambda:(int(lab.miners[foreign].call('eth_blockNumber'),16) if foreign=='evm' else lab.miners[foreign].call('getblockcount'))
    lab.miners['btx']=live_market.RPC(cfg['b']);cfg['miners']['btx']=dict(cfg['b'],address=cfg['miners']['btx']['address'])
    a,b,sid=lab.start(case,False)
    def get(node):
        try:return node.market('getswap',{'swap_id':sid})
        except RuntimeError as e:
            if 'NOT_FOUND' in str(e):return {}
            raise
    live_market.wait(lambda:get(b).get('funding_broadcast'),600,lab.step)
    lab.restart_argv('a', recheck_hash=True)
    lab.stop_node(a)
    lab.record('a_stopped',heights={foreign:height(),'btx':b.call('getblockcount')})
    sb=live_market.wait(lambda:get(b) if get(b).get('stage')=='refunded' else None,1800,lab.step)
    lab.start_node(a,'a')
    sa=live_market.wait(lambda:(lambda s:s if s.get('stage')=='refunded' else None)(get(a)),1800,lab.step)
    result={'swap_id':sid,'initiator':sa['stage'],'responder':sb['stage'],'secret_exposed':sa['secret_exposed'],
            'status':'PASS' if sa['stage']==sb['stage']=='refunded' and not sa['secret_exposed'] else 'FAIL'}
    lab.record('refund_result',**result);(out/'REFUND_REPORT.json').write_text(json.dumps(result,indent=1))
    print(json.dumps(result,indent=1));return 0 if result['status']=='PASS' else 1

def balances(args):
    """For EVM pairs: what each node's EVM account put into and got back from the HTLC, from
    every receipt, and what the contract still holds."""
    d=Path(args.dir).resolve();cfg=json.loads((d/'lab.json').read_text())
    if 'evm' not in cfg['miners']:raise SystemExit('balances is for EVM pairs')
    x=live_market.RPC(cfg['miners']['evm']);coin=PAIRS[cfg['pair']]['coin']
    accounts={}
    for n in ('a','b'):
        info=live_market.RPC(cfg[n]).call('getswapwalletinfo',[{}],'w')
        accounts[n]=next(e['address'] for e in info['foreign_accounts'] if e['asset'].startswith('evm:')).lower()
    sent={n:0 for n in accounts};gas={n:0 for n in accounts}
    block_height=int(x.call('eth_blockNumber'),16)
    block_tag=hex(block_height)
    for i in range(block_height+1):
        for tx in x.call('eth_getBlockByNumber',[hex(i),True])['transactions']:
            for n,a in accounts.items():
                if tx['from'].lower()==a:
                    r=x.call('eth_getTransactionReceipt',[tx['hash']])
                    status=r.get('status') if r is not None else None
                    if status not in ('0x0','0x1'):
                        raise RuntimeError('Missing or invalid receipt status for '+tx['hash'])
                    # A revert charges gas but does not transfer transaction value.
                    gas[n]+=int(r['gasUsed'],16)*int(r['effectiveGasPrice'],16)
                    if status=='0x1':
                        value=int(tx['value'],16)
                        # Final account balances cannot separate a direct transfer from an HTLC payout.
                        if value and (tx.get('to') or '').lower()!=CONTRACT.lower():
                            raise RuntimeError('Non-HTLC value transfer from a lab account: '+tx['hash'])
                        sent[n]+=value
    report={'block_height':block_height,'contract_balance':int(x.call('eth_getBalance',[CONTRACT,block_tag]),16)}
    for n,a in accounts.items():
        final=int(x.call('eth_getBalance',[a,block_tag]),16)
        report[n]={'locked':sent[n],'gas':gas[n],'received':final-100*coin+sent[n]+gas[n]}
    report['value_conserved']=sum(report[n]['locked'] for n in accounts)==sum(report[n]['received'] for n in accounts)+report['contract_balance']
    print(json.dumps(report,indent=1));return 0 if report['value_conserved'] else 1

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    sub=p.add_subparsers(dest='command',required=True)
    u=sub.add_parser('up',help='start and fund a lab, write lab.json')
    u.add_argument('--pair',choices=sorted(PAIRS),required=True)
    u.add_argument('--dir',required=True,help='new, empty lab directory')
    u.add_argument('--btxd',default=str(HERE.parents[2]/'build/bin/btxd'))
    u.add_argument('--bitcoind',default='bitcoind');u.add_argument('--litecoind',default='litecoind')
    u.add_argument('--foundry',help='directory with anvil and forge')
    u.add_argument('--init-hex',help='SwapNetHTLC creation code instead of building it with forge')
    u.add_argument('--port-base',type=int,default=30000,help='ports base+10..base+31 on 127.0.0.1')
    for name in ('down','balances'):sub.add_parser(name).add_argument('--dir',required=True)
    r=sub.add_parser('refund',help='run the offline-counterparty refund qualification')
    r.add_argument('--dir',required=True)
    r.add_argument('--output',type=Path,help='New results directory (default: DIR/refund)')
    args=p.parse_args(argv)
    if args.command=='up':
        args.btxd=str(Path(shutil.which(args.btxd) or args.btxd).resolve())
        for tool in ('bitcoind','litecoind'):setattr(args,tool,shutil.which(getattr(args,tool)) or getattr(args,tool))
        return up(args)
    return {'down':down,'refund':refund,'balances':balances}[args.command](args)

if __name__=='__main__':raise SystemExit(main())
