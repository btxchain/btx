"""Direct enrolled financial routing policy shared by the embedded application.

Cryptographic admission is native. This layer binds the financial wallet identity
inside the signed envelope to the identity provisioned for that TLS endpoint.
The persistent existing SwapNet journal remains the operation/ACK authority.
"""
from .canonical import loads, dumps, exact_fields, integer
from .errors import require, SwapError
from .assets import Asset

PRIVATE_PEER_BASE = 1 << 52
FINANCIAL_COMMANDS = frozenset({'swrfq', 'swquote', 'swterms', 'swreceipt', 'swcap', 'sworeq'})
PUBLIC_COMMANDS = frozenset({'swget', 'swprov', 'swoget', 'swopage', 'swoffer',
                             'swdget', 'swdir', 'swrget', 'swref'})


class PrivateRoutingPolicy:
    def __init__(self, network, config):
        config=dict(config)
        config.setdefault('settlement_policy',{'mode':'NATIVE_ONLY','allowed_assets':[]})
        config.setdefault('high_assurance',False)
        exact_fields(config, {'required', 'local_identity', 'peers','settlement_policy','high_assurance'})
        require(config['required'] is True, 'PRIVATE_CONFIG', 'Explicit private routing required')
        local, rows = config['local_identity'], config['peers']
        require(type(local) is str and 0 < len(local) <= 256 and '\x00' not in local,
                'PRIVATE_CONFIG', 'Invalid local financial identity')
        require(type(rows) is dict and 1 <= len(rows) <= 32,
                'PRIVATE_CONFIG', 'One to 32 enrolled endpoints required')
        self.network, self.local, self.peers = network, local, {}
        policy=config['settlement_policy']
        exact_fields(policy,{'mode','allowed_assets'})
        require(policy['mode'] in {'NATIVE_ONLY','COMPATIBILITY'} and type(policy['allowed_assets']) is list
                and len(policy['allowed_assets'])<=32 and type(config['high_assurance']) is bool,
                'PRIVATE_ROUTE_POLICY','Invalid private settlement policy')
        self.route_mode=policy['mode'];self.high_assurance=config['high_assurance']
        require(not self.high_assurance or self.route_mode=='NATIVE_ONLY','PRIVATE_ROUTE_POLICY',
                'High assurance endpoints require native-only settlement')
        self.native_asset=Asset('btx',network).id;self.allowed_assets={self.native_asset}
        for asset in policy['allowed_assets']:
            parsed=Asset.parse(asset)
            require(parsed.family in {'btc','ltc','evm'} and asset not in self.allowed_assets,
                    'PRIVATE_ROUTE_POLICY','External routes must use unique explicit chain identifiers')
            self.allowed_assets.add(asset)
        require(self.route_mode=='COMPATIBILITY' or len(self.allowed_assets)==1,
                'PRIVATE_ROUTE_POLICY','Native-only profile cannot allow external settlements')
        identities = set()
        for raw_peer, identity in rows.items():
            require(type(raw_peer) is str and raw_peer.isascii() and raw_peer.isdecimal(),
                    'PRIVATE_CONFIG', 'Invalid private peer identifier')
            peer = int(raw_peer)
            integer(peer, lo=PRIVATE_PEER_BASE, hi=PRIVATE_PEER_BASE + 65535)
            require(str(peer) == raw_peer and type(identity) is str and 0 < len(identity) <= 256
                    and '\x00' not in identity and identity != local and identity not in identities,
                    'PRIVATE_CONFIG', 'Ambiguous private financial identity')
            identities.add(identity)
            self.peers[peer] = identity

    def settlement_classification(self, assets):
        result=[]
        for asset in sorted(set(assets)):
            family=Asset.parse(asset).family
            label=('NATIVE_PQ_AUTHORIZATION' if asset==self.native_asset else
                   'QUANTUM_VULNERABLE_EXTERNAL' if family in {'btc','ltc','evm'} else 'EXTERNAL_UNQUALIFIED')
            result.append({'asset':asset,'assurance':label,'permitted_for_new_commitment':asset in self.allowed_assets})
        return result

    def require_settlement(self,*assets):
        require(all(asset in self.allowed_assets for asset in assets),'PRIVATE_SETTLEMENT_ROUTE',
                'Private settlement route is not explicitly allowed; existing recovery obligations retain their original authority')
        return self.settlement_classification(assets)

    def migration_preflight(self,journal):
        # Read only. Never overwrite, re-sign, delete, or retroactively qualify
        # the signed terms or grants of an existing financial obligation.
        from .journal import local_load
        active=[]
        with journal.store.lock:
            rows=journal.store.db.execute("SELECT id,stage,body FROM sn_negotiations WHERE stage NOT IN ('complete','refunded','cancelled','rejected') ORDER BY id")
            for sid,stage,raw in rows:
                state=local_load(raw);quote=state.get('quote',{})
                signatures=[quote.get('signature')]+list(state.get('signatures',{}).values())
                legacy=any(type(sig) is not str or not sig.startswith('BTXCCSIG1:') for sig in signatures)
                q=quote.get('quote',{});assets=[q[k] for k in ('sell_asset','buy_asset') if k in q]
                restricted=not assets or any(asset not in self.allowed_assets for asset in assets)
                if legacy or restricted:
                    active.append({'swap_id':sid,'stage':stage,
                        'signature_profile':'HISTORICAL_NATIVE_OR_UNQUALIFIED' if legacy else 'BTX-SWAPNET-SIG1',
                        'route_restricted':restricted,'original_terms_preserved':True,
                        'recovery_path':'EXPLICIT_OFFLINE_RECOVERY_OR_ORIGINAL_AUTHORIZED_PROFILE'})
        return {'status':'MIGRATION_RECOVERY_REQUIRED' if active else 'READY',
                'active_obligations_requiring_review':len(active),'obligations':active,
                'new_private_commitments_permitted':not active,'automatic_resigning':False,
                'historical_terms_modified':False,
                'action':'Finish original authorized profile or use explicit offline recovery; any profile migration requires a separately authenticated bilateral agreement'}

    def _scope(self, peer, command, raw, incoming):
        require(peer in self.peers, 'PRIVATE_REQUIRED', 'Financial message requires an enrolled PQ channel')
        if command == 'swcap':
            body = loads(raw)
            require(type(body) is dict and body.get('network') == self.network,
                    'NETWORK', 'Private capability network mismatch')
            return body
        wrapper = loads(raw)
        exact_fields(wrapper, {'packet', 'hops'})
        packet = wrapper['packet']
        require(type(packet) is dict and type(packet.get('body')) is dict,
                'PRIVATE_SCOPE', 'Financial envelope is missing')
        require(type(packet.get('signature')) is str and packet['signature'].startswith('BTXCCSIG1:'),
                'PRIVATE_SIGNATURE', 'Private financial envelope requires the qualified signature profile')
        body = packet['body']
        sender, recipient = (self.peers[peer], self.local) if incoming else (self.local, self.peers[peer])
        require(body.get('network') == self.network and body.get('sender') == sender,
                'PRIVATE_SCOPE', 'Financial sender is not the enrolled endpoint')
        broadcast = command == 'swrfq' and body.get('kind') == 'rfq' and body.get('recipient') == '*'
        require(body.get('recipient') == recipient or broadcast,
                'PRIVATE_SCOPE', 'Private financial relay or recipient mismatch rejected')
        if incoming:
            require(type(wrapper['hops']) is int and wrapper['hops'] == 0,
                    'PRIVATE_SCOPE', 'Private financial messages cannot request relay')
        else:
            # Hops are outside the signed packet. Force direct delivery without
            # changing the financial operation, nonce, sequence or signature.
            wrapper['hops'] = 0
        return wrapper

    def send(self, callback, peer, command, raw):
        if command in FINANCIAL_COMMANDS:
            try:
                value = self._scope(peer, command, raw, False)
            except (SwapError, ValueError, TypeError):
                return False
            return bool(callback(peer, command, dumps(value).decode()))
        require(command in PUBLIC_COMMANDS, 'PRIVATE_COMMAND', 'Unknown application command')
        return bool(callback(peer, command, raw))

    def ingress(self, peer, command, raw):
        if command in FINANCIAL_COMMANDS:
            self._scope(peer, command, raw, True)
        else:
            require(command in PUBLIC_COMMANDS, 'PRIVATE_COMMAND', 'Unknown application command')

    def targets(self, recipient, connected, exclude=None):
        return [peer for peer, identity in sorted(self.peers.items())
                if peer in connected and peer != exclude and (recipient == '*' or identity == recipient)]

    def info(self, connected):
        return {'required': True, 'profile': 'ENROLLED_DIRECT_PQ',
                'configured_counterparties': len(self.peers),
                'connected_counterparties': sum(peer in connected for peer in self.peers),
                'financial_public_fallback': False, 'financial_application_relay': False,
                'operation_identity': 'DURABLE_SWAPNET_JOURNAL', 'automatic_spend_atoms': '0',
                'settlement_policy':self.route_mode,'high_assurance':self.high_assurance,
                'transport_assurance':'ENROLLED_PQ_CHANNEL',
                'settlement_routes':self.settlement_classification(self.allowed_assets),
                'complete_pq_settlement_required':self.route_mode=='NATIVE_ONLY',
                'external_compatibility_explicit':self.route_mode=='COMPATIBILITY'}
