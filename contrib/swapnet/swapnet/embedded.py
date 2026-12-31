"""Entry points called only by the compiled, isolated CPython node host.

No HTTP server or helper process is launched. Native callbacks carry authenticated
RPC roles out-of-band. The peer transport can call on_message, never rpc. Only a
fixed allowlist can reach the native wallet; PQ secret material never returns.
"""
import json
import os
from pathlib import Path
import sys
import time
from decimal import Decimal
from urllib.parse import quote
from .errors import SwapError,require
from .assets import Asset
from .application import NativeIdentity
from .market_application import Application as MarketApplication
from .market_setup import configure_bitcoin
from .deployment import CONTRACT, INIT_HASH
from .deployment_attestation import verify_deployment
from .private_storage import protect_private_directory
from .authorization import Principal
from .journal import Journal
from .store import Store
from .vault import ForeignKeyVault,atomic_private_write
from .drivers import UTXODriver
from .evm_driver import EVMDriver
from .rpcclient import LocalRPC,discover_bitcoin
from .recovery import export_bundle
from .directory import dial_endpoint, https_contact

NATIVE_METHODS=frozenset({'getblockchaininfo','getblockhash','getblockcount','getbestblockhash','getblockheader','getblock',
 'getrawtransaction','gettxout','scantxoutset','getmempoolentry','gettxspendingprevout','getdescriptorinfo','deriveaddresses','validateaddress','listsinceblock',
 'decodescript','decodepsbt','decoderawtransaction','createpsbt','finalizepsbt','sendrawtransaction','testmempoolaccept',
 'listwallets','getwalletinfo','getnewaddress','getaddressinfo','listunspent','listlockunspent','lockunspent','gettransaction','listtransactions',
 'exportpqkey','walletcreatefundedpsbt','walletprocesspsbt','importdescriptors','signmessage','verifymessage','_swapnet_private_sign','_swapnet_private_verify','_swapnet_private_verify_evidence','_swapnet_public_sign','_swapnet_public_verify','_swapnet_import_htlc','_swapnet_connect_peer','_swapnet_note_candidate','_swapnet_peer_group','_shared_p2p'})

class Host:
    def __init__(self,config_json,core_call,send):
        self.config=json.loads(config_json);self.core_call=core_call;self.send=send;self.errors=[]
        self.network=self.config['network'];self.directory=Path(self.config['datadir'])/'swapnet'
        require(not self.directory.is_symlink(),'DATABASE_PATH','SwapNet directory cannot be a symlink')
        self.directory.mkdir(mode=0o700,parents=True,exist_ok=True)
        protect_private_directory(self.directory)
        self.store=Store(self.directory/'state.sqlite')
        try:
            self.journal=Journal(self.store)
            require(self.store.db.execute('SELECT count(*) FROM sessions').fetchone()[0]==0,'LEGACY_STATE','Legacy observer sessions require offline review; preserve their database and native wallet')
            self._wallet=self.config.get('wallet','') or self.journal.setting('native_wallet','')
            keypath=self.directory/'vault.key'
            if not keypath.exists():atomic_private_write(keypath,os.urandom(32))
            require(keypath.is_file() and not keypath.is_symlink(),'VAULT_PATH','Unsafe wrapping key')
            if os.name!='nt':require(keypath.stat().st_uid==os.getuid() and not keypath.stat().st_mode&0o077,'VAULT_PERMISSIONS','Wrapping key must be private')
            master=keypath.read_bytes();require(len(master)==32,'VAULT_FORMAT','Wrong wrapping key length')
            self.vault=ForeignKeyVault(self.directory/'foreign-vault.json',master)
            if not self.vault.path.exists():self.vault.save()
            private_transport=self.config.get('private_transport')
            self.private_recovery_offline=self.config.get('private_recovery_offline',False)
            require(type(self.private_recovery_offline) is bool and (not self.private_recovery_offline or
                    (private_transport is not None and self.config.get('market_startup_mode')=='recovery')),
                    'PRIVATE_CONFIG','Offline private recovery requires explicit recovery-only startup')
            self.private_migration=None
            if private_transport is not None:
                from .private_transport import PrivateRoutingPolicy
                private_policy=PrivateRoutingPolicy(self.network,private_transport)
                self.private_migration=private_policy.migration_preflight(self.journal)
                if not self.private_recovery_offline and not self.private_migration['new_private_commitments_permitted']:
                    raise SwapError('PRIVATE_MIGRATION_REQUIRED',
                        'Active historical signatures or restricted settlement routes require original-profile completion or explicit offline recovery before private financial activation')
                saved_identity=self.journal.setting('identity')
                require(saved_identity is None or saved_identity==private_policy.local,
                        'PRIVATE_IDENTITY','Private local identity differs from the existing durable wallet identity')
                # Financial identity selection creates no treasury key or authority.
                # Private financial signing uses the separately enrolled CryptoCore
                # identity service; public discovery keeps its native wallet binding.
                if saved_identity is None:self.journal.set_setting('identity',private_policy.local)
            self.identity=NativeIdentity(self.network,self.journal,self.native,self.wallet,
                                         private=private_transport is not None,offline_recovery=self.private_recovery_offline,
                                         cryptocore_active=self.config.get('cryptocore_active') is True)
            native_asset=Asset('btx',self.network).id
            self.drivers={native_asset:UTXODriver(native_asset,self.native,self.wallet,self.wallet,self.journal,self.vault,
                               network=self.network,confirmations=self.config.get('btx_confirmations',20))}
            self.startup_errors={}
            policies=self.journal.setting('asset_policies',{})
            for asset,policy in policies.items():
                try:self.drivers[asset]=self.configure_asset(policy,saved=True)
                except SwapError as e:self.startup_errors[asset]=e.code
            # Discover an already-running same-network Bitcoin node without new ports,
            # installers, downloaded binaries, seeds, or assumptions about liquidity.
            # Never substitute a discovered wallet for an explicit Bitcoin policy
            # that failed validation during restore.
            if not any(asset.startswith('btc:') for asset in policies):
                try:self.auto_bitcoin()
                except SwapError as e:self.startup_errors['bitcoin_auto']=e.code
            directory_url=self.config.get('directory_url') or ''
            directory_endpoint=self.config.get('directory_endpoint') or ''
            try:
                if directory_url:https_contact(directory_url)
            except SwapError as e:
                self.startup_errors['directory_url']=e.code;directory_url=''
            try:
                if directory_endpoint:dial_endpoint(directory_endpoint)
            except SwapError as e:
                self.startup_errors['directory_endpoint']=e.code;directory_endpoint=''
            self.app=MarketApplication(self.store,self.network,self.identity,self.vault,self.drivers,self.send,
                                 configure_asset=self.configure_asset,wallet_info=self.wallet_info,
                                 clear_startup_error=self.clear_startup_error,
                                 export_recovery=lambda passphrase:export_bundle(self.journal,self.directory,passphrase,self.network),
                                 client_version=self.config.get('client_version'),
                                 cryptocore_active=self.config.get('cryptocore_active') is True,
                                 cryptocore_mode=self.config.get('cryptocore_mode'),
                                 cryptocore_network_sha384=self.config.get('cryptocore_network_sha384'),
                                 private_transport=private_transport,
                                 startup_mode=self.config.get('market_startup_mode') or None,
                                 directory_bootstrap=self.config.get('directory_bootstrap', True),
                                 directory_url=directory_url,
                                 directory_endpoint=directory_endpoint,
                                 connect_peer=lambda endpoint:self.native('_swapnet_connect_peer',endpoint),
                                 note_candidate=lambda endpoint:self.native('_swapnet_note_candidate',endpoint),
                                 peer_group=lambda peer:self.native('_swapnet_peer_group',str(peer)),
                                 setup_bitcoin=lambda policy:configure_bitcoin(self,policy),
                                 shared_core=lambda op,body:self.native('_shared_p2p',op,body))
            # btxd refuses native RPC until this host is built (RPC warmup), so
            # reserved funding inputs are locked again from the first ticks.
            self._relock_pending=set(self.drivers)
            self._reattach_next=0.0
        except BaseException:
            self.store.close()
            raise
    def clear_startup_error(self, asset):
        self.startup_errors.pop(asset, None)
        if asset.startswith('btc:'):
            self.startup_errors.pop('bitcoin_auto', None)

    def native(self,method,*params):return self._call('',method,params)
    def selected_wallet(self):
        wallets=self.native('listwallets')
        require(type(wallets) is list,'WALLET_STATE','Native wallet list unavailable')
        if self._wallet:
            require(self._wallet in wallets,'WALLET_UNLOADED','Bound SwapNet wallet is not loaded');return self._wallet
        require(len(wallets)==1,'WALLET_SELECTION','Load exactly one wallet or set -swapnetwallet; discovery remains available')
        selected=wallets[0];self.journal.set_setting('native_wallet',selected)
        self._wallet=selected;return selected
    def wallet(self,method,*params):return self._call(self.selected_wallet(),method,params)
    def _call(self,wallet,method,params):
        require(method in NATIVE_METHODS,'NATIVE_METHOD','Native method is outside the internal allowlist')
        try:
            raw=self.core_call(wallet,method,json.dumps(list(params),separators=(',',':'),allow_nan=False))
            require(type(raw) is str and len(raw)<=4_194_304,'RPC_RESPONSE_LIMIT','Native result exceeds bound')
            return json.loads(raw,parse_float=Decimal)
        except SwapError:raise
        except LookupError as e:
            # The embedded bridge uses this exact token for a not-found RPC.
            # Any other LookupError stays a failure so a missing reply is not
            # treated as an absent transaction and broadcast again.
            if type(e) is LookupError and str(e)=='native-absent':
                raise SwapError('CHAIN_RPC','Native object is absent') from e
            raise SwapError('NATIVE_RPC','Native chain/wallet operation failed; inspect the node status') from e
        except Exception as e:raise SwapError('NATIVE_RPC','Native chain/wallet operation failed; inspect the node status') from e
    def _bitcoin(self,rpc,policy=None,family='btc'):
        policy=policy or {};info=rpc('getblockchaininfo')
        native_chain=self.config.get('chain','main')
        # Litecoin Core names its only test network "test".
        other=native_chain if family=='btc' else 'test'
        expected='main' if native_chain=='main' else 'regtest' if native_chain=='regtest' else other
        require(info['chain']==expected,'GENESIS_MISMATCH','Automatic Bitcoin discovery must match the native network class')
        asset=Asset(family,rpc('getblockhash',0)).id
        if policy:require(policy['asset']==asset,'GENESIS_MISMATCH','Configured Bitcoin genesis differs')
        wallets=rpc('listwallets');selected=policy.get('wallet','')
        if selected:require(selected in wallets,'WALLET_UNLOADED','Configured Bitcoin wallet is not loaded')
        else:require(len(wallets)==1,'WALLET_SELECTION','Bitcoin requires one loaded wallet or an explicit local wallet policy');selected=wallets[0]
        wrpc=LocalRPC(rpc.url.rstrip('/')+'/wallet/'+quote(selected,safe=''),cookie_path=rpc.cookie_path,timeout=rpc.timeout)
        watch=wrpc
        if 'watch_wallet' in policy:
            observer=policy['watch_wallet']
            require(type(observer) is str and 0<len(observer)<=256 and observer!=selected and observer in wallets,
                    'WATCH_WALLET','Select a separate loaded Bitcoin watch wallet')
            watch=LocalRPC(rpc.url.rstrip('/')+'/wallet/'+quote(observer,safe=''),
                           cookie_path=rpc.cookie_path,timeout=rpc.timeout)
            watch_info=watch('getwalletinfo')
            # Litecoin Core 0.21 has no descriptor wallets; its watch wallet is a legacy
            # wallet without private keys, and HTLCs are imported with importmulti.
            require((watch_info.get('descriptors') is True or family=='ltc') and watch_info.get('private_keys_enabled') is False,
                    'WATCH_WALLET','Bitcoin watch wallet must use descriptors and disable private keys')
        if family=='ltc':hrp={'main':'ltc','regtest':'rltc'}.get(info['chain'],'tltc')
        else:hrp={'main':'bc','regtest':'bcrt'}.get(info['chain'],'tb')
        return UTXODriver(asset,rpc,wrpc,watch,self.journal,self.vault,network=self.network,hrp=hrp,
                          fee_rate=policy.get('fee_rate',2),
                          confirmations=policy.get('confirmations',12 if family=='ltc' else 6))
    def auto_bitcoin(self):
        chain=self.config.get('chain','main')
        if chain not in {'main','regtest','signet','testnet4'}:return
        # An account without a resolvable home has no default Bitcoin datadir.
        try:home=Path.home()
        except RuntimeError:return
        rpc=discover_bitcoin(home,chain,sys.platform)
        if rpc:
            driver=self._bitcoin(rpc)
            if driver.asset.id not in self.drivers:self.drivers[driver.asset.id]=driver
    def configure_asset(self,policy,*,saved=False):
        require(type(policy) is dict,'ASSET_POLICY','Asset policy must be an object')
        allowed={'asset','rpc_url','cookie_path','wallet','watch_wallet','fee_rate','confirmations','contract','runtime_hash','deployment'}
        require(set(policy)<=allowed and {'asset','rpc_url'}<=set(policy),'ASSET_POLICY','Unsupported or missing asset policy fields')
        asset=Asset.parse(policy['asset']);require(asset.family in {'btc','ltc','evm'},'ASSET_POLICY','Native BTX binding is immutable')
        rpc=LocalRPC(policy['rpc_url'],cookie_path=policy.get('cookie_path'))
        if asset.family in {'btc','ltc'}:return self._bitcoin(rpc,policy,asset.family)
        require('watch_wallet' not in policy,'ASSET_POLICY','Watch wallet is Bitcoin-only')
        require({'contract','runtime_hash'}<=set(policy),'ASSET_POLICY','EVM requires the deployed address and exact runtime code hash')
        contract=policy['contract'];manifest=policy.get('deployment')
        def pinned():
            require('deployment' in policy,'DEPLOYMENT_REQUIRED','Install an owner-verified deployment manifest before new EVM trades')
            require(type(manifest) is dict and manifest.get('creation_hash')==INIT_HASH,'DEPLOYMENT_CREATION','Creation bytecode must be the pinned init code')
            if manifest.get('kind')=='create2':
                require(contract.lower()==CONTRACT,'DEPLOYMENT_ADDRESS','CREATE2 trades use the pinned contract address')
        # A newly set policy must carry the pinned creation manifest. A saved policy loads without one: v0.34.16
        # cannot store it, and its existing obligations still need this driver. New trades check it either way.
        if not saved:
            require('deployment' in policy,'ASSET_POLICY','EVM requires the deployed address, runtime hash, and creation manifest')
            pinned()
        driver=EVMDriver(asset.id,rpc,self.journal,self.vault,contract,policy['runtime_hash'])
        def new_trade_ready():
            pinned();return verify_deployment(rpc,contract,manifest)
        driver.new_trade_ready=new_trade_ready
        return driver
    def wallet_info(self):
        loaded=False;warning=None
        try:
            wallets=self.native('listwallets')
            loaded=(self._wallet in wallets) if self._wallet else len(wallets)==1
            if self._wallet and self._wallet not in wallets:
                warning='Bound wallet is not loaded. loadwallet is required after a restart; createwallet does not reload it.'
        except SwapError as e:
            warning=e.code
        out={'native_wallet':self._wallet,'wallet_loaded':loaded,'wallet_warning':warning,
             'identity':self.identity.peek(),'foreign_keys_separate':True,
             'wrapping_key_protection':'local-owner-filesystem','startup_errors':self.startup_errors,'foreign_accounts':[]}
        for asset,driver in self.drivers.items():
            if driver.family=='evm':out['foreign_accounts'].append({'asset':asset,'address':driver._account()[2]})
        return out
    def rpc(self,principal,owner,wallet,method,params_json):
        try:
            require(type(owner) is bool,'AUTH','Role must be supplied by native host')
            if wallet:
                if method=='getswaptradepreview':
                    # A review lookup must not establish a wallet binding or
                    # probe a wallet merely to inspect its historical terms.
                    require(not self._wallet or wallet==self._wallet,'WALLET_SCOPE','RPC wallet differs from the bound SwapNet wallet')
                elif not self._wallet:
                    require(owner,'OWNER_REQUIRED','Only an owner may establish the native wallet binding')
                    require(wallet in self.native('listwallets'),'WALLET_UNLOADED','Requested wallet not loaded')
                    self.journal.set_setting('native_wallet',wallet);self._wallet=wallet
                if method!='getswaptradepreview':
                    require(wallet==self._wallet,'WALLET_SCOPE','RPC wallet differs from the bound SwapNet wallet')
            require(len(params_json)<=65536,'RPC_REQUEST_LIMIT','Request too large')
            params=json.loads(params_json)
            result=self.app.rpc(Principal(principal,owner,wallet or self._wallet),method,params)
            if self.app.private_transport is not None and method in {'getswapnetworkinfo','getswaphealth','getswapvalidationinfo','getswaprouteinfo'}:
                result['private_recovery_offline']=self.private_recovery_offline
                result['private_transport']=self.app.private_transport.info(self.app.peers)
                result['private_migration']=self.app.private_transport.migration_preflight(self.journal)
            return json.dumps({'result':result},separators=(',',':'),allow_nan=False)
        except SwapError as e:return json.dumps({'error':e.as_dict()},separators=(',',':'))
        except (ValueError,KeyError,TypeError):return json.dumps({'error':{'code':'PARAMS','message':'Malformed request or local state'}})
    def on_peer(self,peer,connected):
        if connected:self.app.peer_connected(peer)
        else:self.app.peer_disconnected(peer)
    def on_message(self,peer,command,payload):
        # swprov "[]" is a list and raises AttributeError. Any peer payload
        # must be counted and dropped, not allowed to stop the worker.
        try:self.app.on_message(peer,command,payload)
        except SwapError as e:self.app.note_packet_error(e.code,e.message)
        except Exception:self.app.note_packet_error('PACKET','Rejected packet')
    def relock(self):
        # Retried every tick until it works, so a wallet loaded after startup
        # still gets its reserved inputs back before new funding is planned.
        for asset in sorted(self._relock_pending):
            try:self.drivers[asset].relock()
            except SwapError as e:self.startup_errors[asset]=e.code
            else:
                self._relock_pending.discard(asset);self.startup_errors.pop(asset,None)
    def reattach(self):
        # A chain client that was down when btxd started is retried here, like
        # relock, so its swaps (and the offline refund) do not wait for a restart.
        policies=self.journal.setting('asset_policies',{})
        for asset in sorted(a for a in self.startup_errors if a in policies and a not in self.drivers):
            try:driver=self.configure_asset(policies[asset],saved=True)
            except SwapError as e:self.startup_errors[asset]=e.code
            else:
                self.drivers[asset]=driver;self._relock_pending.add(asset);self.startup_errors.pop(asset,None)
        if 'bitcoin_auto' in self.startup_errors and not any(a.startswith('btc:') for a in self.drivers):
            try:self.auto_bitcoin()
            except SwapError as e:self.startup_errors['bitcoin_auto']=e.code
            else:
                self.startup_errors.pop('bitcoin_auto',None)
                self._relock_pending.update(a for a in self.drivers if a.startswith('btc:'))
    def _reattach_due(self):
        if not any(a=='bitcoin_auto' or (':' in a and a not in self.drivers) for a in self.startup_errors):return False
        now=time.monotonic()
        if now<self._reattach_next:return False
        # A client that hangs costs one RPC timeout per minute, not one per tick.
        self._reattach_next=now+60;return True
    def tick(self):
        if self._relock_pending:self.relock()
        if self._reattach_due():self.reattach()
        self.app.coordinator.reannounce()
        try:self.app.tick()
        except SwapError as e:self.app.last_tick_error=e.as_dict()
    def close(self):self.app.close()
