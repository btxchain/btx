#!/usr/bin/env python3
"""Create an isolated disposable BTX regtest, fund a test wallet, run Atlas's
native Rust Money/Rpc exercise, then stop only the node this script owns.
No existing datadir, external RPC endpoint or mainnet wallet is accepted.
Native mining failure is a FAIL, not bypassed by changing consensus flags.
"""
from __future__ import annotations
import argparse,json,os,socket,subprocess,tempfile,time,uuid
from pathlib import Path

def port():
 with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]

def spend_allowed(height):
 return type(height) is int and height>=101

def modelnet_options(btxd, datadir):
 result = subprocess.run([str(btxd), f'-datadir={datadir}', '-chain=regtest', '-help'],
                         capture_output=True, text=True, check=True, timeout=10)
 options = (line.split(maxsplit=1) for line in result.stdout.splitlines())
 return ['-modelnet=0'] if any(parts and parts[0] == '-modelnet' for parts in options) else []

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--btxd',type=Path,required=True);p.add_argument('--cli',type=Path,required=True);p.add_argument('--repo',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--accept-disposable-regtest',action='store_true');a=p.parse_args()
 if not a.accept_disposable_regtest:p.error('Explicit disposable-regtest consent required')
 binaries=[x.resolve(strict=True) for x in [a.btxd,a.cli]]
 if a.out.exists():p.error('Refusing existing report path')
 if not (a.repo/'gui/atlas/Cargo.lock').is_file():p.error('Reviewed committed Cargo.lock required')
 with tempfile.TemporaryDirectory(prefix='atlas-regtest-') as temp:
  data = Path(temp)
  try:
   optional_args = modelnet_options(binaries[0], data)
  except (OSError, subprocess.SubprocessError) as error:
   p.error(f'Could not read options from the selected btxd: {error}')
  rpcport=port();log=(data/'node.log').open('wb')
  node=subprocess.Popen([str(binaries[0]),f'-datadir={data}','-chain=regtest','-server=1','-listen=0','-connect=0','-dnsseed=0','-discover=0',*optional_args,f'-rpcport={rpcport}','-rpcbind=127.0.0.1','-rpcallowip=127.0.0.1'],stdin=subprocess.DEVNULL,stdout=log,stderr=log)
  def cli(method,*params,wallet=None,timeout=180):
   command=[str(binaries[1]),f'-datadir={data}','-chain=regtest',f'-rpcport={rpcport}']
   if wallet:command += [f'-rpcwallet={wallet}']
   command += [method,*[x if isinstance(x,str) else json.dumps(x) for x in params]]
   result=subprocess.run(command,capture_output=True,text=True,timeout=timeout,check=True).stdout.strip()
   try:return json.loads(result)
   except json.JSONDecodeError:return result
  report={'scope':'Disposable native regtest only','checks':[],'status':'FAIL'}
  try:
   deadline=time.monotonic()+60
   while time.monotonic()<deadline:
    if node.poll() is not None:raise RuntimeError('Owned node exited: '+(data/'node.log').read_text(errors='replace')[-4000:])
    try:
     if cli('getblockchaininfo').get('chain')=='regtest':break
    except (subprocess.CalledProcessError,subprocess.TimeoutExpired):pass
    time.sleep(.3)
   else:raise RuntimeError('Node did not become ready')
   wallet='atlas-qualification-'+uuid.uuid4().hex[:12];cli('createwallet',wallet)
   def tail(path):
    try:return path.read_text(errors='replace')[-2000:]
    except OSError:return ''
   def abort(message):
    raise RuntimeError(f'{message}\n{tail(data/"node.log")}')
   try:
    info=cli('getblockchaininfo')
   except Exception as e:
    abort(e)
   if not isinstance(info,dict) or info.get('chain')!='regtest':abort('chain is not regtest')
   report['checks'].append('chain is regtest')
   try:
    winfo=cli('getwalletinfo',wallet=wallet)
   except Exception as e:
    abort(e)
   if not isinstance(winfo,dict):abort('getwalletinfo did not return an object')
   report['checks'].append('getwalletinfo returns an object')
   try:
    mining=cli('getnewaddress',wallet=wallet)
   except Exception as e:
    abort(e)
   if not isinstance(mining,str):abort('getnewaddress did not return a string')
   report['checks'].append('getnewaddress returns a string')
   mine=subprocess.Popen([str(binaries[1]),f'-datadir={data}','-chain=regtest',f'-rpcport={rpcport}',f'-rpcwallet={wallet}','generatetoaddress','101',mining],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
   height=None;last=None;still=0;deadline=time.monotonic()+180
   while time.monotonic()<deadline:
    if mine.poll() is not None:break
    try:
     seen=cli('getblockchaininfo',timeout=10);height=seen.get('blocks') if isinstance(seen,dict) else None
    except (subprocess.CalledProcessError,subprocess.TimeoutExpired):
     time.sleep(1);continue
    if isinstance(height,int) and height>=101:break
    if height==last:still+=1
    else:still=0;last=height
    if still>=15 and isinstance(height,int) and height<101:mine.terminate();break
    time.sleep(1)
   if mine.poll() is None:
    mine.terminate()
    try:mine.wait(timeout=5)
    except subprocess.TimeoutExpired:mine.kill();mine.wait()
   tip=cli('getblockchaininfo');height=tip.get('blocks') if isinstance(tip,dict) else None
   if not spend_allowed(height):
    log_tail=tail(data/'node.log')+'\n'+tail(data/'regtest'/'debug.log')
    if 'ExactReplay required before ConnectTip' in log_tail:
     raise RuntimeError(
      f'CPU consensus mode deferred block connection at tip height {height}. '
      'This disposable script left -matmulvalidation unchanged. A no-device regtest stops before the spend height. '
      'Transaction and script checks were not relaxed.\n'+log_tail)
    raise RuntimeError(f'Qualification stops when the chain does not reach the mined height (tip height {height}). MatMul was not disabled.\n{log_tail}')
   else:
    recipient=cli('getnewaddress',wallet=wallet)
    command=['cargo','run','--locked','-p','btx-atlas-core','--example','qualify_regtest','--','--endpoint',f'127.0.0.1:{rpcport}','--cookie',str(data/'regtest/.cookie'),'--wallet',wallet,'--recipient',recipient,'--accept-disposable-regtest','yes']
    result=subprocess.run(command,cwd=a.repo/'gui/atlas',capture_output=True,text=True,timeout=900)
    if result.returncode!=0:
     raise RuntimeError(f'cargo example exited {result.returncode}\nstdout:\n{(result.stdout or "")[-4000:]}\nstderr:\n{(result.stderr or "")[-4000:]}')
    report['native']=json.loads(result.stdout);cli('generatetoaddress',1,mining)
    observed=cli('gettransaction',report['native']['txid'],wallet=wallet)
    if observed.get('confirmations',0)<1:raise RuntimeError('Transaction did not confirm')
    report.update(status='PASS',confirmation=observed,checks=['native RPC authentication','exact recipient amount','unsigned preparation','native signing','broadcast','duplicate-sign denial','duplicate-broadcast denial','regtest confirmation'])
  except Exception as e:
   report['error']=str(e);raise
  finally:
   try:cli('stop')
   except Exception:pass
   try:node.wait(timeout=15)
   except subprocess.TimeoutExpired:
    node.terminate()
    try:node.wait(timeout=10)
    except subprocess.TimeoutExpired:node.kill();node.wait()
   log.close();a.out.write_text(json.dumps(report,indent=2)+'\n')
if __name__=='__main__':main()
