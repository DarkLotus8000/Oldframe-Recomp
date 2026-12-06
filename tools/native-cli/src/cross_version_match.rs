//! Exact instruction-byte donor contracts; matching is not ABI verification.
use crate::{coverage::{decode, Index}, executable_gaps::Decoder, pe};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

type Result<T> = std::result::Result<T, String>;

#[derive(Deserialize)]
pub struct DonorIndex {
    input_path: Option<Value>,
    pub(crate) functions: Vec<Donor>,
}

#[derive(Deserialize)]
pub(crate) struct Donor {
    pub(crate) start: u64,
    pub(crate) instruction_count: usize,
    pub(crate) byte_length: usize,
    pub(crate) sha256: String,
    pub(crate) name: String,
    pub(crate) signature: Option<String>,
}

impl DonorIndex {
    pub fn input_path(&self) -> Option<&str> {
        self.input_path.as_ref().and_then(Value::as_str)
    }
}

fn fingerprint<'a>(addresses: &[u64], decoder: &mut Decoder,
               read: impl Fn(u64) -> &'a [u8]) -> Result<Option<(usize, String)>> {
    let mut digest = Sha256::new();
    let mut length = 0;
    for &address in addresses {
        let bytes = read(address);
        let Some(size) = decoder.length(bytes, address)? else { return Ok(None); };
        digest.update(&bytes[..size]);
        length += size;
    }
    Ok(Some((length, format!("{:x}", digest.finalize()))))
}

fn contract(start: u64, count: usize, length: usize, digest: &str,
            candidates: &[&Donor]) -> Option<Value> {
    let first = candidates.first()?;
    if candidates.iter().any(|row| row.name != first.name || row.signature != first.signature) {
        return None;
    }
    Some(json!({
        "warframe_start": start, "instruction_count": count, "byte_length": length,
        "sha256": digest, "ee_name": first.name, "ee_signature": first.signature,
        "ee_addresses": candidates.iter().map(|row| row.start).collect::<Vec<_>>(),
    }))
}

pub fn matches(image: &[u8], index: &Index, donor: &DonorIndex) -> Result<Value> {
    let mapped = pe::FileMappings::new(image)?;
    let mut decoder = Decoder::new()?;
    let mut lookup = HashMap::<(usize, usize, &str), Vec<&Donor>>::new();
    for row in &donor.functions {
        lookup.entry((row.instruction_count, row.byte_length, &row.sha256)).or_default().push(row);
    }
    let mut matches = Vec::new();
    let mut failures = 0;
    for function in &index.functions {
        let addresses = decode(&function.instruction_deltas, function.start)?;
        let Some((length, digest)) = fingerprint(&addresses, &mut decoder, |pc| mapped.address_bytes(pc))? else {
            failures += 1;
            continue;
        };
        let key = (addresses.len(), length, digest.as_str());
        if let Some(row) = lookup.get(&key).and_then(|rows| contract(function.start, addresses.len(), length, &digest, rows)) {
            matches.push(row);
        }
    }
    Ok(json!({
        "warframe_sha256": index.executable_sha256, "ee_input_path": donor.input_path,
        "warframe_functions": index.functions.len(), "ee_named_functions": donor.functions.len(),
        "exact_contract_matches": matches.len(), "decode_failures": failures, "matches": matches,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_order_and_decode_failure() {
        let mut decoder = Decoder::new().unwrap();
        let body = [0x90, 0x66, 0x90, 0xc3, 0x0f];
        let read = |pc: u64| &body[pc as usize..];
        let (size, digest) = fingerprint(&[3, 1, 0, 0], &mut decoder, read).unwrap().unwrap();
        assert_eq!(size, 5);
        assert_eq!(digest, format!("{:x}", Sha256::digest([0xc3, 0x66, 0x90, 0x90, 0x90])));
        assert!(fingerprint(&[4], &mut decoder, read).unwrap().is_none());
    }

    #[test]
    fn identical_contracts_keep_all_addresses_and_ambiguity_is_rejected() {
        let mut rows: DonorIndex = serde_json::from_value(json!({"functions": [
            {"start": 2, "instruction_count": 1, "byte_length": 1, "sha256": "x", "name": "a", "signature": null},
            {"start": 1, "instruction_count": 1, "byte_length": 1, "sha256": "x", "name": "a"}
        ]})).unwrap();
        assert_eq!(contract(10, 1, 1, "x", &[&rows.functions[0], &rows.functions[1]]).unwrap()["ee_addresses"], json!([2, 1]));
        rows.functions[1].signature = Some("different".into());
        assert!(contract(10, 1, 1, "x", &[&rows.functions[0], &rows.functions[1]]).is_none());
    }
}
