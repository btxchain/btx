//! Wallet ownership stays in btxd. Atlas freezes exact unsigned transaction semantics,
//! checks recipients/change/fees, then requires separate native sign and broadcast review.
use crate::{amount::Amount, now_ms, random_id, rpc::Rpc, Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use zeroize::Zeroize;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Recipient {
    pub address: String,
    pub amount: String,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendDraft {
    pub wallet: String,
    pub recipients: Vec<Recipient>,
    #[serde(default)]
    pub inputs: Vec<Input>,
    pub maximum_fee: String,
    #[serde(default = "default_rate")]
    pub fee_rate: String,
    #[serde(default = "yes")]
    pub replaceable: bool,
    /// Empty leaves change selection to the wallet. A model or URI cannot set this.
    #[serde(default)]
    pub change_address: String,
    /// Subtracts the whole fee from the single recipient. The review checks that sum.
    #[serde(default)]
    pub subtract_fee: bool,
}
fn default_rate() -> String {
    "2".into()
}
fn yes() -> bool {
    true
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub txid: String,
    pub vout: u32,
}
#[derive(Clone, Serialize)]
pub struct PlanView {
    pub id: String,
    pub wallet: String,
    pub recipients: Vec<Recipient>,
    pub fee: String,
    pub change: String,
    pub input_count: usize,
    pub unsigned_digest: String,
    pub state: String,
    pub expires_at_ms: u64,
    pub txid: Option<String>,
    pub change_address: String,
    pub fee_taken_from_recipient: bool,
}
struct Plan {
    view: PlanView,
    psbt: String,
    raw: Option<String>,
    skeleton: Value,
    epoch: u64,
    created: u64,
}
impl Drop for Plan {
    fn drop(&mut self) {
        self.psbt.zeroize();
        if let Some(h) = self.raw.as_mut() {
            h.zeroize();
        }
    }
}
#[derive(Default)]
pub struct Money {
    plans: HashMap<String, Plan>,
}
impl SendDraft {
    pub fn validate(&self) -> Result<()> {
        if self.wallet.len() > 256 || self.wallet.chars().any(char::is_control) {
            return Err(Error::new("WALLET", "Choose a wallet"));
        }
        if self.recipients.is_empty() || self.recipients.len() > 32 || self.inputs.len() > 512 {
            return Err(Error::new(
                "SEND_SIZE",
                "Use 1–32 recipients and at most 512 explicit inputs",
            ));
        }
        let mut total = Amount::from_atoms(0)?;
        let mut addresses = std::collections::HashSet::new();
        for r in &self.recipients {
            if r.address.len() > 256
                || r.address.is_empty()
                || !r.address.bytes().all(|x| x.is_ascii_alphanumeric())
                || !addresses.insert(&r.address)
            {
                return Err(Error::new("RECIPIENT", "Invalid or duplicate recipient"));
            }
            let amount = Amount::parse(&r.amount)?;
            if amount.atoms() == 0 {
                return Err(Error::new("AMOUNT", "A recipient amount must be positive"));
            }
            total = total.checked_add(amount)?;
        }
        let ceiling = Amount::parse(&self.maximum_fee)?;
        let _ = total.checked_add(ceiling)?;
        let rate: serde_json::Number = self
            .fee_rate
            .parse()
            .map_err(|_| Error::new("FEE_RATE", "Invalid exact fee rate"))?;
        let r = rate.to_string();
        if r.contains(['e', 'E', '-', '+'])
            || r.len() > 16
            || Amount::parse(&r)?.atoms() > Amount::parse("10000")?.atoms()
        {
            return Err(Error::new(
                "FEE_RATE",
                "Fee rate must be a decimal between 0 and 10000 atoms/vB",
            ));
        }
        if self.subtract_fee && self.recipients.len() != 1 {
            return Err(Error::new(
                "FEE",
                "Subtract the fee only when there is exactly one recipient",
            ));
        }
        if !self.change_address.is_empty()
            && (self.change_address.len() > 256
                || !self
                    .change_address
                    .bytes()
                    .all(|x| x.is_ascii_alphanumeric())
                || self
                    .recipients
                    .iter()
                    .any(|r| r.address == self.change_address))
        {
            return Err(Error::new(
                "CHANGE",
                "Change address must be a different valid address",
            ));
        }
        let mut inputs = std::collections::HashSet::new();
        for i in &self.inputs {
            if i.txid.len() != 64
                || !i.txid.bytes().all(|b| b.is_ascii_hexdigit())
                || !inputs.insert((i.txid.to_ascii_lowercase(), i.vout))
            {
                return Err(Error::new(
                    "INPUT",
                    "Invalid or duplicate coin-control input",
                ));
            }
        }
        Ok(())
    }
    pub fn summary(&self) -> Result<String> {
        self.validate()?;
        let change = if self.change_address.is_empty() {
            "The wallet may reserve a new change address.".to_owned()
        } else {
            format!("Change, when one exists, must use {}.", self.change_address)
        };
        let fee_note = if self.subtract_fee {
            "The fee is subtracted from the single recipient. The reduced output plus the fee must equal the approved amount."
        } else {
            "Recipients receive the approved amounts. The fee is additional."
        };
        Ok(format!("Wallet: {}\n{}\n\nMaximum fee: {} BTX\nFee rate: {} atoms/vB\n{fee_note}\nExplicit inputs: {}\nReplaceable: {}\n{change}\n\nCreates an unsigned PSBT. No signing or broadcast.",crate::rpc::wallet_label(Some(&self.wallet)),self.recipients.iter().map(|r|format!("{} BTX → {}",r.amount,r.address)).collect::<Vec<_>>().join("\n"),self.maximum_fee,self.fee_rate,self.inputs.len(),self.replaceable))
    }
}
/// Plans kept at once.
const MAX_PLANS: usize = 8;
impl Money {
    pub fn clear(&mut self) {
        self.plans.clear();
    }
    /// The plan a new one may take the place of: the oldest the node has accepted, then the oldest
    /// that was never signed. A signed plan, or one with an unknown result, is never dropped.
    fn replaceable_plan(&self) -> Option<String> {
        ["BROADCAST_SUBMITTED_NOT_CONFIRMED", "UNSIGNED"]
            .iter()
            .find_map(|state| {
                self.plans
                    .iter()
                    .filter(|(_, plan)| plan.view.state == *state)
                    .min_by_key(|(_, plan)| plan.created)
                    .map(|(id, _)| id.clone())
            })
    }
    pub fn create(&mut self, rpc: &Rpc, draft: SendDraft, epoch: u64) -> Result<PlanView> {
        draft.validate()?;
        self.plans
            .retain(|_, p| now_ms().saturating_sub(p.created) < 600_000);
        let retired = if self.plans.len() < MAX_PLANS {
            None
        } else {
            Some(self.replaceable_plan().ok_or_else(|| {
                Error::new(
                    "QUEUE_FULL",
                    "Eight transaction plans are signed or have an unknown result; wait until one expires",
                )
            })?)
        };
        let mut expected: BTreeMap<String, i64> = BTreeMap::new();
        let mut subtract_script = None;
        let mut outputs = Vec::new();
        for (index, r) in draft.recipients.iter().enumerate() {
            let valid = rpc.call("validateaddress", &json!([r.address]), None, 20)?;
            if valid.get("isvalid") != Some(&Value::Bool(true)) {
                return Err(Error::new("ADDRESS", "Node rejected a destination"));
            }
            let script = valid
                .get("scriptPubKey")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    Error::new("ADDRESS", "Node did not return an exact destination script")
                })?
                .to_ascii_lowercase();
            if expected.contains_key(&script) {
                return Err(Error::new("RECIPIENT", "Duplicate recipient script"));
            }
            let amount = Amount::parse(&r.amount)?;
            if draft.subtract_fee && index == 0 {
                subtract_script = Some(script.clone());
            }
            expected.insert(script, amount.atoms());
            let mut map = serde_json::Map::new();
            map.insert(r.address.clone(), amount.json()?);
            outputs.push(Value::Object(map));
        }
        let expected_change_script = if !draft.change_address.is_empty() {
            let valid = rpc.call("validateaddress", &json!([draft.change_address]), None, 20)?;
            if valid.get("isvalid") != Some(&Value::Bool(true)) {
                return Err(Error::new("CHANGE", "Node rejected the change address"));
            }
            let change_script = valid
                .get("scriptPubKey")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    Error::new("CHANGE", "Node did not return an exact change script")
                })?
                .to_ascii_lowercase();
            if expected.contains_key(&change_script) {
                return Err(Error::new(
                    "CHANGE",
                    "Change address must be a different valid address",
                ));
            }
            Some(change_script)
        } else {
            None
        };
        let rate: serde_json::Number = draft
            .fee_rate
            .parse()
            .map_err(|_| Error::new("FEE_RATE", "Invalid fee rate"))?;
        let mut options = json!({"add_inputs":draft.inputs.is_empty(),"lockUnspents":false,"replaceable":draft.replaceable,"fee_rate":rate});
        if !draft.change_address.is_empty() {
            options["changeAddress"] = json!(draft.change_address);
        }
        if draft.subtract_fee {
            options["subtractFeeFromOutputs"] = json!([0]);
        }
        let reply = rpc.call(
            "walletcreatefundedpsbt",
            &json!([draft.inputs, outputs, 0, options, true]),
            Some(&draft.wallet),
            60,
        )?;
        let fee = Amount::from_value(
            reply
                .get("fee")
                .ok_or_else(|| Error::new("PSBT", "Missing fee"))?,
        )?;
        if fee > Amount::parse(&draft.maximum_fee)? {
            return Err(Error::new(
                "FEE_CEILING",
                "Prepared fee exceeds the approved maximum. Nothing signed.",
            ));
        }
        let psbt = reply
            .get("psbt")
            .and_then(Value::as_str)
            .filter(|p| p.len() <= 1_048_576)
            .ok_or_else(|| Error::new("PSBT", "Missing/oversized PSBT"))?
            .to_owned();
        let decoded = rpc.call("decodepsbt", &json!([psbt]), None, 20)?;
        let tx = decoded
            .get("tx")
            .ok_or_else(|| Error::new("PSBT", "Missing unsigned transaction"))?;
        let change_pos = reply
            .get("changepos")
            .and_then(Value::as_i64)
            .ok_or_else(|| Error::new("PSBT", "Missing change position"))?;
        let vout = tx
            .get("vout")
            .and_then(Value::as_array)
            .ok_or_else(|| Error::new("PSBT", "Missing outputs"))?;
        if change_pos < -1 || change_pos >= vout.len() as i64 {
            return Err(Error::new("CHANGE", "Invalid change position"));
        }
        let mut change = Amount::from_atoms(0)?;
        for (i, o) in vout.iter().enumerate() {
            let amount = Amount::from_value(
                o.get("value")
                    .ok_or_else(|| Error::new("OUTPUT", "Missing output amount"))?,
            )?;
            let script = o
                .pointer("/scriptPubKey/hex")
                .and_then(Value::as_str)
                .ok_or_else(|| Error::new("OUTPUT", "Missing output script"))?
                .to_ascii_lowercase();
            if i as i64 == change_pos {
                let address = o
                    .pointer("/scriptPubKey/address")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        Error::new("CHANGE", "Cannot establish change address ownership")
                    })?;
                let owned =
                    rpc.call("getaddressinfo", &json!([address]), Some(&draft.wallet), 20)?;
                // ismine must be boolean true. External signers report ismine and pass.
                // Watch-only change cannot be spent by this signing wallet.
                if owned.get("ismine") != Some(&Value::Bool(true)) {
                    if owned.get("iswatchonly") == Some(&Value::Bool(true)) {
                        return Err(Error::new(
                            "CHANGE",
                            "Change output is watch-only and cannot be spent by this wallet",
                        ));
                    }
                    return Err(Error::new(
                        "CHANGE",
                        "Change output is not owned by the selected wallet",
                    ));
                }
                if let Some(ref want) = expected_change_script {
                    if &script != want {
                        return Err(Error::new(
                            "CHANGE",
                            "Change address differs from the approved address",
                        ));
                    }
                }
                change = amount;
            } else {
                let approved = expected.remove(&script);
                let matches = match approved {
                    Some(n) if subtract_script.as_deref() == Some(script.as_str()) => {
                        n == amount
                            .atoms()
                            .checked_add(fee.atoms())
                            .ok_or_else(|| Error::new("FEE", "Fee arithmetic overflow"))?
                    }
                    Some(n) => n == amount.atoms(),
                    None => false,
                };
                if !matches {
                    return Err(Error::new(
                        "OUTPUT_CHANGED",
                        "Unsigned transaction does not exactly match approved recipients",
                    ));
                }
            }
        }
        if !expected.is_empty() {
            return Err(Error::new(
                "OUTPUT_MISSING",
                "An approved recipient is absent",
            ));
        }
        let skeleton = transaction_skeleton(tx)?;
        let input_count = skeleton["vin"].as_array().map_or(0, Vec::len);
        if !draft.inputs.is_empty() {
            let got: std::collections::BTreeSet<_> = skeleton["vin"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| {
                    (
                        v["txid"].as_str().unwrap_or("").to_owned(),
                        v["vout"].as_u64().unwrap_or(u64::MAX),
                    )
                })
                .collect();
            let wanted: std::collections::BTreeSet<_> = draft
                .inputs
                .iter()
                .map(|i| (i.txid.to_lowercase(), u64::from(i.vout)))
                .collect();
            if got != wanted {
                return Err(Error::new("INPUT_CHANGED", "Coin-control inputs changed"));
            }
        }
        let id = random_id()?;
        let now = now_ms();
        let view = PlanView {
            id: id.clone(),
            wallet: draft.wallet,
            recipients: draft.recipients,
            fee: fee.decimal(),
            change: change.decimal(),
            input_count,
            unsigned_digest: crate::hash(skeleton.to_string().as_bytes()),
            state: "UNSIGNED".into(),
            expires_at_ms: now + 600_000,
            txid: None,
            change_address: draft.change_address.clone(),
            fee_taken_from_recipient: draft.subtract_fee,
        };
        if let Some(old) = retired {
            self.plans.remove(&old);
        }
        self.plans.insert(
            id,
            Plan {
                view: view.clone(),
                psbt,
                raw: None,
                skeleton,
                epoch,
                created: now,
            },
        );
        Ok(view)
    }
    pub fn view(&self, id: &str, epoch: u64) -> Result<PlanView> {
        Ok(self.plan(id, epoch)?.view.clone())
    }
    fn plan(&self, id: &str, epoch: u64) -> Result<&Plan> {
        let p = self
            .plans
            .get(id)
            .ok_or_else(|| Error::new("PLAN", "Unknown transaction plan"))?;
        if p.epoch != epoch || now_ms().saturating_sub(p.created) >= 600_000 {
            return Err(Error::new(
                "PLAN_EXPIRED",
                "Transaction plan expired or connection changed",
            ));
        }
        Ok(p)
    }
    pub fn summary(&self, id: &str, epoch: u64) -> Result<String> {
        let v = &self.plan(id, epoch)?.view;
        let fee_note = if v.fee_taken_from_recipient {
            "The fee was subtracted from the single recipient."
        } else {
            "The fee is additional to the recipient amounts."
        };
        let no_change = Amount::parse(&v.change)?.atoms() == 0;
        let change_note = match (no_change, v.change_address.is_empty()) {
            (true, true) => "There is no change output.".to_owned(),
            (true, false) => format!(
                "There is no change output. The reviewed address {} was not paid.",
                v.change_address
            ),
            (false, true) => {
                "Change address was chosen by the wallet when change exists.".to_owned()
            }
            (false, false) => format!("Change was restricted to {}.", v.change_address),
        };
        Ok(format!("Wallet: {}\n{}\n\nFee: {} BTX\n{fee_note}\nChange: {} BTX\n{change_note}\nInputs: {}\nUnsigned digest: {}\nStatus: {}\n\nApprovals apply only to this exact transaction.",crate::rpc::wallet_label(Some(&v.wallet)),v.recipients.iter().map(|r|format!("{} BTX → {}",r.amount,r.address)).collect::<Vec<_>>().join("\n"),v.fee,v.change,v.input_count,v.unsigned_digest,v.state))
    }
    pub fn psbt(&self, id: &str, epoch: u64) -> Result<String> {
        Ok(self.plan(id, epoch)?.psbt.clone())
    }
    pub fn sign(&mut self, rpc: &Rpc, id: &str, epoch: u64) -> Result<PlanView> {
        self.plan(id, epoch)?;
        let p = self.plans.get_mut(id).unwrap();
        if p.view.state != "UNSIGNED" {
            return Err(Error::new(
                "PLAN_STATE",
                "Plan is not unsigned; never repeat an uncertain signing operation",
            ));
        }
        p.view.state = "SIGNING_UNKNOWN".into();
        let signed = rpc.call(
            "walletprocesspsbt",
            &json!([p.psbt, true, "ALL", true]),
            Some(&p.view.wallet),
            120,
        )?;
        let psbt = signed
            .get("psbt")
            .and_then(Value::as_str)
            .filter(|x| x.len() <= 1_048_576)
            .ok_or_else(|| Error::new("PSBT", "Signed PSBT missing"))?;
        let decoded = rpc.call("decodepsbt", &json!([psbt]), None, 20)?;
        if transaction_skeleton(&decoded["tx"])? != p.skeleton {
            return Err(Error::new(
                "TX_CHANGED",
                "Signing changed transaction semantics",
            ));
        }
        p.psbt.zeroize();
        p.psbt = psbt.to_owned();
        let final_tx = rpc.call("finalizepsbt", &json!([p.psbt]), None, 20)?;
        if final_tx.get("complete") != Some(&Value::Bool(true)) {
            p.view.state = "PARTIALLY_SIGNED".into();
            return Ok(p.view.clone());
        }
        let raw = final_tx
            .get("hex")
            .and_then(Value::as_str)
            .filter(|s| s.len() <= 2_000_000)
            .ok_or_else(|| Error::new("TX", "Final transaction missing"))?;
        let decoded = rpc.call("decoderawtransaction", &json!([raw]), None, 20)?;
        if transaction_skeleton(&decoded)? != p.skeleton {
            return Err(Error::new(
                "TX_CHANGED",
                "Final transaction changed approved outputs, inputs, or locktime",
            ));
        }
        p.raw = Some(raw.into());
        p.view.txid = decoded
            .get("txid")
            .and_then(Value::as_str)
            .map(str::to_owned);
        p.view.state = "SIGNED_NOT_BROADCAST".into();
        Ok(p.view.clone())
    }
    pub fn broadcast(&mut self, rpc: &Rpc, id: &str, epoch: u64) -> Result<PlanView> {
        self.plan(id, epoch)?;
        let p = self.plans.get_mut(id).unwrap();
        if p.view.state != "SIGNED_NOT_BROADCAST" {
            return Err(Error::new(
                "PLAN_STATE",
                "Transaction is not ready for a first broadcast",
            ));
        }
        let raw = p
            .raw
            .as_ref()
            .ok_or_else(|| Error::new("TX", "Missing signed transaction"))?;
        // Unknown is latched before network I/O. No second send follows a timeout.
        p.view.state = "BROADCAST_UNKNOWN".into();
        let result = rpc.call("sendrawtransaction", &json!([raw]), None, 60)?;
        if result.as_str() != p.view.txid.as_deref() {
            return Err(Error::unknown(
                "Broadcast result does not match the reviewed transaction ID",
            ));
        }
        p.view.state = "BROADCAST_SUBMITTED_NOT_CONFIRMED".into();
        Ok(p.view.clone())
    }
    pub fn discard(&mut self, id: &str) {
        self.plans.remove(id);
    }
}
pub fn transaction_skeleton(tx: &Value) -> Result<Value> {
    let integer = |key: &str| {
        tx.get(key)
            .filter(|v| v.is_i64() || v.is_u64())
            .cloned()
            .ok_or_else(|| Error::new("TX", format!("Missing integer {key}")))
    };
    let ins = tx
        .get("vin")
        .and_then(Value::as_array)
        .filter(|x| !x.is_empty() && x.len() <= 512)
        .ok_or_else(|| Error::new("TX", "Invalid input count"))?;
    let outs = tx
        .get("vout")
        .and_then(Value::as_array)
        .filter(|x| !x.is_empty() && x.len() <= 128)
        .ok_or_else(|| Error::new("TX", "Invalid output count"))?;
    let mut vin = Vec::new();
    for i in ins {
        let id = i
            .get("txid")
            .and_then(Value::as_str)
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| Error::new("TX", "Invalid input identity"))?;
        let out = i
            .get("vout")
            .and_then(Value::as_u64)
            .ok_or_else(|| Error::new("TX", "Invalid input index"))?;
        let seq = i
            .get("sequence")
            .and_then(Value::as_u64)
            .ok_or_else(|| Error::new("TX", "Invalid input sequence"))?;
        vin.push(json!({"txid":id.to_lowercase(),"vout":out,"sequence":seq}));
    }
    let mut vout = Vec::new();
    for o in outs {
        let amount = Amount::from_value(&o["value"])?;
        let script = o
            .pointer("/scriptPubKey/hex")
            .and_then(Value::as_str)
            .filter(|s| {
                s.len() <= 20000 && s.len() % 2 == 0 && s.bytes().all(|b| b.is_ascii_hexdigit())
            })
            .ok_or_else(|| Error::new("TX", "Invalid output script"))?;
        vout.push(json!({"atoms":amount.atoms().to_string(),"script":script.to_lowercase()}));
    }
    Ok(json!({"version":integer("version")?,"locktime":integer("locktime")?,"vin":vin,"vout":vout}))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn draft_rejects_float_and_duplicates() {
        let mut d = SendDraft {
            wallet: "test".into(),
            recipients: vec![Recipient {
                address: "btx1qtest".into(),
                amount: "0.00000001".into(),
            }],
            inputs: vec![],
            maximum_fee: "0.001".into(),
            fee_rate: "2".into(),
            replaceable: true,
            change_address: String::new(),
            subtract_fee: false,
        };
        assert!(d.validate().is_ok());
        d.subtract_fee = true;
        assert!(d.validate().is_ok());
        d.recipients.push(Recipient {
            address: "btx1qother".into(),
            amount: "0.00000001".into(),
        });
        assert!(d.validate().is_err());
        d.recipients.pop();
        d.change_address = "btx1qtest".into();
        assert!(d.validate().is_err());
        d.change_address.clear();
        assert!(d.validate().is_ok());
        d.recipients.push(d.recipients[0].clone());
        assert!(d.validate().is_err());
    }
    #[test]
    fn skeleton_excludes_witness_not_outputs() {
        let mut tx = json!({"version":2,"locktime":0,"vin":[{"txid":"a".repeat(64),"vout":0,"sequence":4294967293u64}],"vout":[{"value":"1.00000001","scriptPubKey":{"hex":"0014aabb"}}]});
        let a = transaction_skeleton(&tx).unwrap();
        tx["vin"][0]["txinwitness"] = json!(["abc"]);
        assert_eq!(a, transaction_skeleton(&tx).unwrap());
        tx["vout"][0]["value"] = json!("1.00000002");
        assert_ne!(a, transaction_skeleton(&tx).unwrap());
    }
    fn sample_draft(change_address: &str) -> SendDraft {
        SendDraft {
            wallet: "test".into(),
            recipients: vec![Recipient {
                address: "btx1qtest".into(),
                amount: "0.00000001".into(),
            }],
            inputs: vec![],
            maximum_fee: "0.001".into(),
            fee_rate: "2".into(),
            replaceable: true,
            change_address: change_address.into(),
            subtract_fee: false,
        }
    }
    #[test]
    fn unnamed_wallet_is_explicit_in_draft_summary() {
        let mut draft = sample_draft("");
        draft.wallet.clear();
        assert!(draft
            .summary()
            .unwrap()
            .contains("Wallet: Unnamed wallet (empty name)"));
        draft.wallet = "Unnamed wallet (empty name)".into();
        assert!(draft
            .summary()
            .unwrap()
            .contains("Wallet: \"Unnamed wallet (empty name)\""));

        draft.wallet = "\u{1}".into();
        assert!(draft.summary().is_err());
    }

    #[test]
    fn draft_summary_names_reviewed_change_address() {
        let named = sample_draft("btx1qchange").summary().unwrap();
        assert!(named.contains("Change, when one exists, must use btx1qchange."));
        let open = sample_draft("").summary().unwrap();
        assert!(open.contains("The wallet may reserve a new change address."));
    }
    fn plan_with(change: &str, change_address: &str) -> Money {
        let mut money = Money::default();
        money.plans.insert(
            "p".into(),
            Plan {
                view: PlanView {
                    id: "p".into(),
                    wallet: "test".into(),
                    recipients: vec![Recipient {
                        address: "btx1qtest".into(),
                        amount: "1.00000000".into(),
                    }],
                    fee: "0.00010000".into(),
                    change: change.into(),
                    input_count: 1,
                    unsigned_digest: "00".into(),
                    state: "UNSIGNED".into(),
                    expires_at_ms: crate::now_ms() + 600_000,
                    txid: None,
                    change_address: change_address.into(),
                    fee_taken_from_recipient: false,
                },
                psbt: String::new(),
                raw: None,
                skeleton: serde_json::Value::Null,
                epoch: 3,
                created: crate::now_ms(),
            },
        );
        money
    }
    #[test]
    fn funded_summary_zero_change_does_not_claim_restriction() {
        for change in ["0", "0.00000000"] {
            let text = plan_with(change, "btx1qforeign").summary("p", 3).unwrap();
            assert!(
                text.contains(
                    "There is no change output. The reviewed address btx1qforeign was not paid."
                ),
                "{change}: {text}"
            );
            assert!(!text.contains("restrict"), "{change}: {text}");
        }
        let text = plan_with("0", "").summary("p", 3).unwrap();
        assert!(text.contains("There is no change output."));
        assert!(!text.contains("was not paid"));
        assert!(!text.contains("restrict"));
    }
    #[test]
    fn funded_summary_nonzero_change_names_address() {
        let text = plan_with("0.25000000", "btx1qchange")
            .summary("p", 3)
            .unwrap();
        assert!(text.contains("Change was restricted to btx1qchange."));
        let open = plan_with("0.00000001", "").summary("p", 3).unwrap();
        assert!(open.contains("Change address was chosen by the wallet when change exists."));
    }
    fn spawn_mock_rpc(
        handler: impl Fn(&str, &Value) -> Value + Send + 'static,
    ) -> (Rpc, std::path::PathBuf) {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::os::unix::fs::PermissionsExt;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let cookie_path = std::env::temp_dir().join(format!(
            "atlas-money-cookie-{}-{}",
            std::process::id(),
            addr.port()
        ));
        std::fs::write(&cookie_path, "__cookie__:test").unwrap();
        std::fs::set_permissions(&cookie_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let cookie = crate::auth::CookieSource::new(cookie_path.clone()).unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut s = stream;
                let mut buf = vec![0u8; 65536];
                let mut total = 0usize;
                loop {
                    match s.read(&mut buf[total..]) {
                        Ok(0) => break,
                        Ok(n) => {
                            total += n;
                            if let Some(pos) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n")
                            {
                                let hdr = String::from_utf8_lossy(&buf[..pos]);
                                let cl: usize = hdr
                                    .lines()
                                    .find_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        k.eq_ignore_ascii_case("content-length")
                                            .then(|| v.trim().parse().ok())?
                                    })
                                    .unwrap_or(0);
                                if total >= pos + 4 + cl {
                                    let req: Value =
                                        serde_json::from_slice(&buf[pos + 4..pos + 4 + cl])
                                            .unwrap();
                                    let id = req["id"].clone();
                                    let method = req["method"].as_str().unwrap_or("");
                                    let result = handler(method, &req["params"]);
                                    let body = serde_json::to_vec(
                                        &json!({"result": result, "error": null, "id": id}),
                                    )
                                    .unwrap();
                                    let resp = format!(
                                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                        body.len()
                                    );
                                    let _ = s.write_all(resp.as_bytes());
                                    let _ = s.write_all(&body);
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        });
        (
            Rpc::new(&format!("127.0.0.1:{}", addr.port()), cookie).unwrap(),
            cookie_path,
        )
    }
    #[test]
    fn uppercase_bech32_change_matches_by_canonical_script_pubkey() {
        let (rpc, cookie) = spawn_mock_rpc(|method, params| match method {
            "validateaddress" => {
                let addr = params[0].as_str().unwrap().to_ascii_lowercase();
                if addr == "btx1qrecv" {
                    json!({"isvalid": true, "scriptPubKey": "5120" .to_owned() + &"11".repeat(32)})
                } else {
                    json!({"isvalid": true, "scriptPubKey": "5120".to_owned() + &"22".repeat(32)})
                }
            }
            "walletcreatefundedpsbt" => json!({"psbt": "cHNidP8=", "fee": "0.00010000", "changepos": 1}),
            "decodepsbt" => json!({"tx": {
                "version": 2, "locktime": 0,
                "vin": [{"txid": "a".repeat(64), "vout": 0, "sequence": 4294967293u64}],
                "vout": [
                    {"value": "1.00000000", "scriptPubKey": {"hex": "5120".to_owned() + &"11".repeat(32), "address": "btx1qrecv"}},
                    {"value": "0.50000000", "scriptPubKey": {"hex": "5120".to_owned() + &"22".repeat(32), "address": "btx1qchange"}}
                ]
            }}),
            "getaddressinfo" => json!({"ismine": true, "iswatchonly": false}),
            _ => panic!("unexpected rpc {method}"),
        });
        let draft = SendDraft {
            wallet: "test".into(),
            recipients: vec![Recipient {
                address: "btx1qrecv".into(),
                amount: "1.00000000".into(),
            }],
            inputs: vec![],
            maximum_fee: "0.00100000".into(),
            fee_rate: "2".into(),
            replaceable: true,
            change_address: "BTX1QCHANGE".into(),
            subtract_fee: false,
        };
        let mut money = Money::default();
        let res = money.create(&rpc, draft, 1);
        let _ = std::fs::remove_file(&cookie);
        assert!(res.is_ok(), "uppercase bech32 change failed: {:?}", res.err());
    }
    #[test]
    fn mixed_case_duplicate_recipient_and_change_collision_rejected() {
        let (rpc, cookie) = spawn_mock_rpc(|method, _params| match method {
            "validateaddress" => json!({"isvalid": true, "scriptPubKey": "5120".to_owned() + &"33".repeat(32)}),
            _ => panic!("unexpected rpc {method}"),
        });
        let dup_draft = SendDraft {
            wallet: "test".into(),
            recipients: vec![
                Recipient {
                    address: "btx1qsame".into(),
                    amount: "0.10000000".into(),
                },
                Recipient {
                    address: "BTX1QSAME".into(),
                    amount: "0.20000000".into(),
                },
            ],
            inputs: vec![],
            maximum_fee: "0.00100000".into(),
            fee_rate: "2".into(),
            replaceable: true,
            change_address: String::new(),
            subtract_fee: false,
        };
        let mut money = Money::default();
        let dup_err = money
            .create(&rpc, dup_draft, 1)
            .err()
            .expect("mixed-case duplicate recipient must be rejected");
        assert_eq!(dup_err.code, "RECIPIENT");

        let chg_draft = SendDraft {
            wallet: "test".into(),
            recipients: vec![Recipient {
                address: "btx1qsame".into(),
                amount: "0.10000000".into(),
            }],
            inputs: vec![],
            maximum_fee: "0.00100000".into(),
            fee_rate: "2".into(),
            replaceable: true,
            change_address: "BTX1QSAME".into(),
            subtract_fee: false,
        };
        let chg_err = money
            .create(&rpc, chg_draft, 1)
            .err()
            .expect("mixed-case change collision must be rejected");
        let _ = std::fs::remove_file(&cookie);
        assert_eq!(chg_err.code, "CHANGE");
    }
    #[test]
    fn a_ninth_payment_replaces_a_finished_or_unsigned_plan_only() {
        let (rpc, cookie) = spawn_mock_rpc(|method, _params| match method {
            "validateaddress" => {
                json!({"isvalid": true, "scriptPubKey": "5120".to_owned() + &"11".repeat(32)})
            }
            "walletcreatefundedpsbt" => {
                json!({"fee": "0.00001000", "changepos": -1, "psbt": "cHNidP8BAA=="})
            }
            "decodepsbt" => json!({"tx": {
                "version": 2, "locktime": 0,
                "vin": [{"txid": "a".repeat(64), "vout": 0, "sequence": 4294967293u64}],
                "vout": [{"value": "1.00000000", "scriptPubKey": {"hex": "5120".to_owned() + &"11".repeat(32), "address": "btx1qrecv"}}]
            }}),
            _ => panic!("unexpected rpc {method}"),
        });
        let draft = || SendDraft {
            wallet: "test".into(),
            recipients: vec![Recipient {
                address: "btx1qrecv".into(),
                amount: "1.00000000".into(),
            }],
            inputs: vec![],
            maximum_fee: "0.00100000".into(),
            fee_rate: "2".into(),
            replaceable: true,
            change_address: String::new(),
            subtract_fee: false,
        };
        let mut money = Money::default();
        let ids: Vec<String> = (0..8)
            .map(|_| money.create(&rpc, draft(), 1).unwrap().id)
            .collect();
        let set = |money: &mut Money, id: &str, state: &str, age: u64| {
            let plan = money.plans.get_mut(id).unwrap();
            plan.view.state = state.into();
            plan.created = crate::now_ms() - age;
        };
        for (index, id) in ids.iter().enumerate() {
            set(&mut money, id, "SIGNED_NOT_BROADCAST", 9_000 - index as u64);
        }
        set(&mut money, &ids[1], "UNSIGNED", 8_000);
        set(&mut money, &ids[2], "BROADCAST_SUBMITTED_NOT_CONFIRMED", 1_000);
        set(&mut money, &ids[3], "BROADCAST_UNKNOWN", 9_500);
        set(&mut money, &ids[4], "SIGNING_UNKNOWN", 9_600);

        // The payment the node accepted goes first, although the unsigned plan is older.
        let ninth = money.create(&rpc, draft(), 1).unwrap().id;
        assert_eq!(money.plans.len(), 8);
        assert!(!money.plans.contains_key(&ids[2]));
        assert!(money.plans.contains_key(&ids[1]));
        set(&mut money, &ninth, "PARTIALLY_SIGNED", 0);

        let tenth = money.create(&rpc, draft(), 1).unwrap().id;
        assert!(!money.plans.contains_key(&ids[1]));
        set(&mut money, &tenth, "SIGNED_NOT_BROADCAST", 0);

        // Signed plans and unknown results are all kept.
        let refused = money.create(&rpc, draft(), 1).err().unwrap();
        let _ = std::fs::remove_file(&cookie);
        assert_eq!(refused.code, "QUEUE_FULL");
        for id in [&ids[0], &ids[3], &ids[4], &ids[5], &ids[6], &ids[7], &ninth, &tenth] {
            assert!(money.plans.contains_key(id));
        }
    }
}
