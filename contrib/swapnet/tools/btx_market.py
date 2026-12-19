#!/usr/bin/env python3
"""Portable native CLI frontend. JSON is passed on stdin, never through a shell.
No hosted service, private key import, implicit market making or automatic spend.
"""
from __future__ import annotations
import argparse
import getpass
import json
import os
from pathlib import Path
import subprocess
import sys

COMMANDS={
 'status':'getswapreadiness','mode':'setswapmode','offers':'listswappublicoffers',
 'request-public':'requestpublicswapquote','quotes':'getswapquotes','preview':'previewswap',
 'confirm':'confirmswap','maker-policy':'setswapmarkets','publish':'publishswapoffer',
 'withdraw':'withdrawswapoffer','invite-create':'createswapinvite','invite-inspect':'inspectswapinvite',
 'invite-connect':'connectswapinvite','receipt-export':'exportswapreceipt','receipt-verify':'verifyswapreceipt',
 'bitcoin-setup':'setupswapbitcoin','asset-policy':'setswapassetpolicy','recovery-export':'exportswaprecovery',
 'swaps':'listswaps','refund':'refundswap','resume':'resumeswap','cancel':'cancelswap'
}
def verify_output_path(path, reserved):
 if not os.path.samestat(reserved, path.lstat()):
  raise OSError(f'output path no longer refers to the reserved receipt: {path}')


def main(argv=None):
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('command',choices=COMMANDS);p.add_argument('--cli',default='btx-cli')
 p.add_argument('--datadir',type=Path);p.add_argument('--wallet');p.add_argument('--regtest',action='store_true')
 p.add_argument('--rpcport',type=int,help='RPC port of the selected local node (default: native CLI configuration)')
 inputs=p.add_mutually_exclusive_group()
 inputs.add_argument('--request',type=Path,help='JSON file containing exactly one request object')
 inputs.add_argument('--receipt-file',type=Path,help='Unchanged JSON from receipt-export (receipt-verify only)')
 p.add_argument('--output',type=Path,help='Write the result to a new owner-private file')
 args=p.parse_args(argv)
 if args.rpcport is not None and not 1<=args.rpcport<=65535:p.error('--rpcport must be between 1 and 65535')
 if args.receipt_file and args.command!='receipt-verify':p.error('--receipt-file requires receipt-verify')
 request={}
 input_path=args.receipt_file or args.request
 if input_path:
  if input_path.stat().st_size>65536:p.error('request exceeds 64 KiB')
  request=json.loads(input_path.read_text(encoding='utf-8'))
  if not isinstance(request,dict):p.error('request must contain one JSON object')
  if args.receipt_file:request={'receipt':request}
 if args.command=='recovery-export':
  if request:p.error('recovery passphrases are entered interactively, never read from a JSON file')
  first=getpass.getpass('Independent recovery passphrase: ');second=getpass.getpass('Confirm passphrase: ')
  if first!=second or len(first)<20:p.error('passphrases must match and have at least 20 characters')
  request={'passphrase':first};second=''
 command=[args.cli]
 if args.datadir:command.append('-datadir='+str(args.datadir.resolve()))
 if args.wallet:command.append('-rpcwallet='+args.wallet)
 if args.regtest:command.append('-regtest=1')
 if args.rpcport is not None:command.append(f'-rpcport={args.rpcport}')
 command.extend(['-stdin',COMMANDS[args.command]])
 output = None
 saved = False
 if args.output:
  fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
  output = os.fdopen(fd, 'w', encoding='utf-8')
  reserved = os.fstat(fd)
 try:
  # The native CLI emits UTF-8 JSON for both streamed and saved receipts.
  request_bytes = (json.dumps(request, separators=(',', ':')) + '\n').encode('utf-8')
  completed = subprocess.run(command, input=request_bytes, capture_output=True, timeout=180, check=False)
  def as_bytes(value):
   if isinstance(value, bytes):
    return value
   if isinstance(value, str):
    return value.encode('utf-8')
   return b''
  stdout = as_bytes(completed.stdout)
  stderr = as_bytes(completed.stderr)
  if completed.returncode:
   message = stderr.decode('utf-8', errors='replace').strip()
   print(message or 'Native operation failed', file=sys.stderr)
   return completed.returncode
  reply = stdout.decode('utf-8')
  if output is None:
   stream = getattr(sys.stdout, 'buffer', None)
   if stream is None:
    sys.stdout.write(reply)
   else:
    stream.write(stdout)
  else:
   try:
    verify_output_path(args.output, reserved)
    output.write(reply)
    output.flush()
    os.fsync(output.fileno())
    output.close()
    verify_output_path(args.output, reserved)
   except (OSError, ValueError) as error:
    print(f'Native operation succeeded, but its result could not be saved at the requested path: {error}. '
          'Check the node state before retrying.', file=sys.stderr)
    return 1
   saved = True
   try:
    print(str(args.output.resolve()))
   except UnicodeEncodeError:
    print('Result saved to the requested --output file. This console cannot display its path.', file=sys.stderr)
 finally:
  request.clear()
  if output is not None and not saved:
   try:
    output.close()
   except OSError:
    pass
   try:
    if os.path.samestat(reserved, args.output.lstat()):
     args.output.unlink()
   except FileNotFoundError:
    pass
   except OSError as error:
    print(f'Could not clean up the incomplete result file: {error}', file=sys.stderr)
 return 0
if __name__=='__main__':
 try:raise SystemExit(main())
 except subprocess.TimeoutExpired:
  print('Native CLI timed out. The operation outcome is unknown. Check node state before retrying.',
        file=sys.stderr)
  raise SystemExit(1)
 except (OSError,ValueError) as e:
  print(str(e),file=sys.stderr);raise SystemExit(1)
