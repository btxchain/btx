"""Explicit, bounded replacement of a claim or refund; never reprice principal.

Funding is non-RBF and is never automatically replaced. Replacement spending
transactions retain the same input, branch and beneficiary. EVM replacements
retain the same nonce, value, target and calldata. Owner-approved absolute caps
remain binding, including after mandate revocation.
"""
from .canonical import atoms
from .errors import SwapError, require
from .terms import Agreement

def _counterparty_claim_can_confirm(coordinator, s, incoming, in_name):
    """True when this node already claimed the other leg and that claim can still land."""
    claimed_here = bool(s.get('claim_op'))
    ref = s.get('refs', {}).get(in_name)
    if not ref:
        return claimed_here
    try:
        report = coordinator._driver(incoming.asset).observe(incoming, ref)
    except SwapError:
        return claimed_here
    obs = report.observation
    if obs.refunded and obs.confirmations > 0:
        return False
    return claimed_here or obs.claimed

def _bump_withdraw(coordinator, swap_id, rev, s, agr, new_fee_atoms):
    require(s['stage'] not in {'complete', 'refunded', 'cancelled', 'rejected'},
            'WITHDRAW_SCOPE', 'Swap has no active withdrawal to replace')
    own_name, own, in_name, incoming = coordinator._own(s, agr)
    if s['stage'] == 'withdrawing':
        action = s.get('last_action')
        require(action in {'complete', 'refunded'}, 'WITHDRAW_SCOPE', 'No settled local payout')
        is_refund = s['withdrawing_refund'] if 'withdrawing_refund' in s else (action == 'refunded')
        if is_refund and coordinator._driver(own.asset).family != 'evm' and coordinator._driver(incoming.asset).family == 'evm':
            is_refund = False
        leg = own if is_refund else incoming
        name = own_name if is_refund else in_name
        driver = coordinator._driver(leg.asset)
        require(driver.family == 'evm', 'WITHDRAW_SCOPE', 'Only native EVM withdrawals can be replaced')
        ops = [op for op in coordinator.journal.operations(swap_id, private=True)
               if op['asset'] == leg.asset and op['kind'] == 'withdraw']
        require(ops, 'OPERATION_MISSING', 'No previously prepared withdrawal operation')
    else:
        is_refund = False
        leg = incoming
        name = in_name
        driver = coordinator._driver(leg.asset)
        require(driver.family == 'evm', 'WITHDRAW_SCOPE', 'Swap has no active withdrawal to replace')
        ops = [op for op in coordinator.journal.operations(swap_id, private=True)
               if op['asset'] == leg.asset and op['kind'] == 'withdraw']
        require(ops, 'WITHDRAW_SCOPE', 'Swap has no active withdrawal to replace')
    old = ops[-1]
    new = atoms(new_fee_atoms, positive=True)
    cap = atoms(leg.max_refund_fee_atoms if is_refund else leg.max_claim_fee_atoms) // 2
    if 'retry_of' in old['metadata']:
        orig = next((o for o in ops if o['txid'] == old['metadata']['retry_of']), None)
        require(orig is not None, 'WITHDRAW_SCOPE', 'Original withdrawal record is unavailable')
        cap = driver.withdrawal_retry_remaining_cap(leg, orig, refund=is_refund)
    old_fee = atoms(old['metadata']['fee_atoms'])
    retry_prepared = old['state'] == 'prepared' and 'replacement_of' in old['metadata'] and new == old_fee
    require((retry_prepared and new <= cap) or old_fee < new <= cap,
            'FEE_CAP', 'Withdrawal replacement must increase fee within the withdrawal gas reserve')
    if retry_prepared:
        coordinator.journal.broadcast(old['id'], driver)
        return {'swap_id': swap_id, 'kind': 'withdraw', 'txid': old['txid'],
                'replacement_of': old['metadata']['replacement_of'],
                'fee_atoms': old['metadata']['fee_atoms'], 'beneficiary_changed': False}
    prepared = driver.replace(old, new_fee_atoms)
    require(prepared.txid != old['txid'], 'REPLACEMENT_IDENTICAL', 'Replacement did not change transaction')
    metadata = {**prepared.metadata, 'reference': s['refs'].get(name, {}),
                'fee_atoms': prepared.fee_atoms, 'replacement_of': old['txid']}
    for key in ('retry_of', 'retry_reference'):
        if key in old['metadata']:
            metadata[key] = old['metadata'][key]
    new_id = coordinator.journal.prepare(swap_id, leg.asset, 'withdraw', prepared.txid, prepared.raw, metadata)
    s['updated_at'] = coordinator.now()
    coordinator.journal.save(swap_id, s, rev)
    coordinator.journal.checkpoint()
    coordinator.journal.broadcast(new_id, driver)
    return {'swap_id': swap_id, 'kind': 'withdraw', 'txid': prepared.txid, 'replacement_of': old['txid'],
            'fee_atoms': prepared.fee_atoms, 'beneficiary_changed': False}

def bump(coordinator,ctx,swap_id,kind,new_fee_atoms):
    require(kind in {'claim','refund','withdraw'},'REPLACEMENT_KIND','Only claim/refund/withdraw replacements are supported')
    rev,s=coordinator._owned(ctx,swap_id)
    coordinator._require_effect(swap_id,s)
    agr=Agreement.parse(s['agreement'])
    if kind=='withdraw':
        return _bump_withdraw(coordinator,swap_id,rev,s,agr,new_fee_atoms)
    own_name,own,in_name,incoming=coordinator._own(s,agr)
    leg=own if kind=='refund' else incoming;name=own_name if kind=='refund' else in_name
    key=s['keys']['refund' if kind=='refund' else 'claim'];driver=coordinator._driver(leg.asset)
    new=atoms(new_fee_atoms,positive=True)
    cap=atoms(leg.max_refund_fee_atoms if kind=='refund' else leg.max_claim_fee_atoms)
    oid=s.get(kind+'_op')
    if not oid:
        require(kind=='claim' and driver.family=='evm' and s.get('secret_exposed'),
                'OPERATION_MISSING','No previously prepared spending operation')
        # Half the branch cap remains reserved for the mandatory pull withdrawal.
        require(new<=cap//2,'FEE_CAP','Replacement would consume withdrawal gas reserve')
        previous=[o for o in coordinator.journal.operations(swap_id,private=True)
                  if o['kind']==kind and o['asset']==leg.asset]
        if previous:
            old=previous[-1]
            old_fee=atoms(old['metadata']['fee_atoms'])
            if old_fee<new:
                oid=old['id']
            else:
                require(old['state']=='prepared' and new==old_fee and old_fee<=cap//2,
                        'FEE_CAP','Replacement must increase fee within the signed cap')
                report=driver.observe(leg,s['refs'][name])
                require(not report.observation.conflicting,'CHAIN_CONFLICT','Reconcile chain conflict first')
                s[kind+'_op']=old['id'];s['updated_at']=coordinator.now();coordinator.journal.save(swap_id,s,rev)
                coordinator.journal.checkpoint();coordinator.journal.broadcast(old['id'],driver)
                return {'swap_id':swap_id,'kind':kind,'txid':old['txid'],
                        'replacement_of':old['metadata'].get('replacement_of'),
                        'fee_atoms':old['metadata']['fee_atoms'],'beneficiary_changed':False}
        else:
            template=s.get('claim_template') or driver.prepare_claim_template(swap_id,leg,s['refs'][name],key)
            prepared=driver.finish_claim(leg,s['refs'][name],template,coordinator.vault.secret(swap_id,leg.hashlock))
            require(atoms(prepared.fee_atoms)<=min(new,cap//2),'FEE_CAP','Claim exceeds the requested fee cap')
            metadata={**prepared.metadata,'reference':s['refs'][name],'fee_atoms':prepared.fee_atoms}
            new_id=coordinator.journal.prepare(swap_id,leg.asset,kind,prepared.txid,prepared.raw,metadata)
            s[kind+'_op']=new_id;s['claim_template']=template;s['updated_at']=coordinator.now();coordinator.journal.save(swap_id,s,rev)
            coordinator.journal.checkpoint();coordinator.journal.broadcast(new_id,driver)
            return {'swap_id':swap_id,'kind':kind,'txid':prepared.txid,'replacement_of':None,
                    'fee_atoms':prepared.fee_atoms,'beneficiary_changed':False}
    old=coordinator.journal.operation(oid)
    old_fee=atoms(old['metadata']['fee_atoms'])
    retry_prepared=old['state']=='prepared' and 'replacement_of' in old['metadata'] and new==old_fee
    require((retry_prepared and new<=cap) or old_fee<new<=cap,'FEE_CAP','Replacement must increase fee within the signed cap')
    report=driver.observe(leg,s['refs'][name]);require(not report.observation.conflicting,'CHAIN_CONFLICT','Reconcile chain conflict first')
    if kind=='refund':
        now=report.clock.height if leg.lock_domain=='height' else report.clock.timestamp
        require(now>=leg.lock_value,'REFUND_EARLY','Refund is not mature')
        funding=coordinator.journal.operation(s['fund_op']) if s.get('fund_op') else None
        if funding is not None and not funding['metadata'].get('adopted_output'):
            funding_fee=atoms(funding['metadata']['fee_atoms'])
        else:
            # Adoption's zero is a placeholder, not proof of a free transaction.
            require(driver.family in {'btc','ltc','btx'},'FUNDING_FEE_UNKNOWN','Original funding fee is unavailable')
            funding_fee=atoms(driver.historical_funding_fee(leg,s['refs'][name]))
        require(new+funding_fee<=atoms(s['max_local_fee_atoms']),
                'FEE_CAP','Funding plus replacement refund exceeds local authorization')
        require(not _counterparty_claim_can_confirm(coordinator,s,incoming,in_name),
                'CLAIM_LIVE','Refund replacement refused while the counterparty claim can still confirm')
    else:
        require(s['secret_exposed'],'SECRET_NOT_EXPOSED','Do not disclose a secret through a fee replacement')
    if driver.family=='evm':
        # Half the branch cap remains reserved for the mandatory pull withdrawal.
        require(new<=cap//2,'FEE_CAP','Replacement would consume withdrawal gas reserve')
    if retry_prepared:
        coordinator.journal.broadcast(oid,driver)
        return {'swap_id':swap_id,'kind':kind,'txid':old['txid'],'replacement_of':old['metadata']['replacement_of'],
                'fee_atoms':old['metadata']['fee_atoms'],'beneficiary_changed':False}
    if driver.family=='evm':
        prepared=driver.replace(old,new_fee_atoms)
    elif kind=='refund':prepared=driver.prepare_refund(swap_id,leg,s['refs'][name],key,new_fee_atoms)
    else:
        # A late replacement is only for a claim whose preimage is already public.
        # secret_exposed is saved before broadcast, so a prepared claim that never
        # left this node still has to beat the refund lock.
        late=old.get('state')=='broadcast' or report.observation.claimed or (s.get('role')=='responder' and bool(s.get('secret_exposed')))
        template=driver.prepare_claim_template(swap_id,leg,s['refs'][name],key,new_fee_atoms,replacing=True,allow_late_claim=late)
        prepared=driver.finish_claim(leg,s['refs'][name],template,coordinator.vault.secret(swap_id,leg.hashlock))
    require(prepared.txid!=old['txid'],'REPLACEMENT_IDENTICAL','Replacement did not change transaction')
    metadata={**prepared.metadata,'reference':s['refs'][name],'fee_atoms':prepared.fee_atoms,'replacement_of':old['txid']}
    new_id=coordinator.journal.prepare(swap_id,leg.asset,kind,prepared.txid,prepared.raw,metadata)
    s[kind+'_op']=new_id;s['updated_at']=coordinator.now();coordinator.journal.save(swap_id,s,rev)
    coordinator.journal.checkpoint();coordinator.journal.broadcast(new_id,driver)
    return {'swap_id':swap_id,'kind':kind,'txid':prepared.txid,'replacement_of':old['txid'],
            'fee_atoms':prepared.fee_atoms,'beneficiary_changed':False}
