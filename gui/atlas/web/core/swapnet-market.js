// Native-only operation preparation. Rendering or opening a URI never executes it.
export const INVITE_PREFIX='btx://swapnet/v1/';
export const MAX_INVITE_BYTES=32768;
export const READ_METHODS=Object.freeze(['getswapnetworkinfo','getswapmode','getswapreadiness',
 'listswappublicoffers','getswapquotes','listswaps','getswapauthinfo','getsharedp2pinfo']);
export function atomString(value,{positive=false}={}){
 if(typeof value!=='string'||! /^(0|[1-9][0-9]{0,77})$/.test(value))throw Error('Use an exact unsigned integer amount in asset atoms.');
 const n=BigInt(value);if(n>=(1n<<256n)||(positive&&n===0n))throw Error('Amount is out of range.');return value;
}
export function parseInvitation(value){
 if(typeof value!=='string'||new TextEncoder().encode(value).length>MAX_INVITE_BYTES||!value.startsWith(INVITE_PREFIX))throw Error('Not a supported SwapNet invitation.');
 const token=value.slice(INVITE_PREFIX.length);if(!/^[A-Za-z0-9_-]+$/.test(token))throw Error('Malformed invitation encoding.');
 return Object.freeze({kind:'swapnet',uri:value,requiresNativeVerification:true,connectionStarted:false,spendingAuthority:false});
}
export function unwrap(value){return value&&Object.prototype.hasOwnProperty.call(value,'result')?value.result:value;}
const MAX_DATE_SECONDS=8_640_000_000_000;
// Native atlas_read stringifies every RPC number (strict_json::for_ui). Browser
// fixtures still pass integers. Accept only a safe integer or its canonical decimal.
function offerExpiry(value){
 if(Number.isSafeInteger(value))return value;
 if(typeof value==='string'&&/^(0|[1-9][0-9]*)$/.test(value)){
  const n=Number(value);if(Number.isSafeInteger(n))return n;
 }
 return null;
}
export function offerRows(result,now=Math.floor(Date.now()/1000)){
 return (Array.isArray(result?.offers)?result.offers:[]).flatMap(envelope=>{
  const b=envelope?.body,expiresAt=offerExpiry(b?.expires_at);
  if(!b||typeof b!=='object'||b.withdrawn||expiresAt===null||Math.abs(expiresAt)>MAX_DATE_SECONDS||expiresAt<=now||!['firm','indicative'].includes(b.kind)||!Array.isArray(b.tiers))return [];
  return b.tiers.flatMap((t,index)=>{
   try{
    if(!t||typeof t!=='object')return [];
    const sellAtoms=atomString(t.sell_atoms,{positive:true});
    const grossBuyAtoms=atomString(t.buy_atoms,{positive:true});
    const makerFeeAtoms=atomString(t.maker_fee_atoms);
    const networkFeeCapAtoms=atomString(t.max_receive_network_fee_atoms);
    const minimumReceive=BigInt(grossBuyAtoms)-BigInt(makerFeeAtoms)-BigInt(networkFeeCapAtoms);
    if(minimumReceive<0n)return [];
    return [{provider:b.provider,offerId:b.offer_id,sequence:b.sequence,tier:index,
     kind:b.kind,sellAsset:b.sell_asset,buyAsset:b.buy_asset,sellAtoms,grossBuyAtoms,makerFeeAtoms,
     networkFeeCapAtoms,minimumReceiveAtoms:minimumReceive.toString(),
     slots:t.slots,expiresAt,assurance:b.kind==='firm'?'Maker-local reserved capacity; allocation and on-chain funding still required':'Indicative only; request an exact signed quote'}];
   }catch{return [];}
  });
 });
}
export async function prepareReviewed(bridge,method,request,wallet=null){
 if(!bridge||bridge.mode==='demo'||bridge.mode==='disconnected')throw Error('Connect to the native BTX node first.');
 // Always one RPC request object. Do not flatten keys into positional arguments.
 return unwrap(await bridge.prepare(method,[request],wallet));
}
export function previewId(prepared){
 const id=prepared?.id??prepared?.operation_id??prepared?.prepared?.id;
 if(typeof id!=='string'||id.length===0)throw Error('The native review did not return an operation identifier. Nothing was executed.');return id;
}
export function marketRequest(form){
 for(const key of ['numerator','denominator','max_input_atoms'])atomString(form[key],{positive:true});
 for(const key of ['maker_fee_atoms','max_receive_network_fee_atoms'])atomString(form[key]);
 if(!Number.isSafeInteger(form.expires_at)||form.expires_at<=0)throw Error('Invalid market expiry.');
 return {...form};
}
