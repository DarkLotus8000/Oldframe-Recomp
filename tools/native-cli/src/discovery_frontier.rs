use serde_json::{json, Value};
use std::collections::HashMap;

type Result<T> = std::result::Result<T, String>;

pub fn report(startup: &Value, ida: &Value) -> Result<Value> {
    let mut functions = HashMap::new();
    for function in ida["functions"].as_array().ok_or("missing functions")? {
        functions.insert(function["start"].as_u64().ok_or("invalid function start")?, function);
    }
    let mut targets = Vec::new();
    for text in startup["unresolved_direct_targets"].as_array().ok_or("missing targets")? {
        let text = text.as_str().ok_or("invalid target string")?;
        let address = if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16)
        } else {
            text.parse::<u64>()
        }.map_err(|e| e.to_string())?;
        let function = functions.get(&address).copied();
        let mut callees = Vec::new();
        if let Some(row) = function {
            for target in row["direct_callees"].as_array().ok_or("missing direct callees")? {
                callees.push(format!("{:#010x}", target.as_u64().ok_or("invalid callee")?));
            }
        }
        targets.push(json!({
            "address": text, "recognized_function": function.is_some(),
            "name": function.map(|row| &row["name"]),
            "instruction_count": function.map(|row| &row["instruction_count"]),
            "direct_callees": callees,
            "indirect_transfers": function.map(|row| &row["indirect_transfers"]),
        }));
    }
    Ok(json!({
        "discovered_instructions": startup["discovered_instructions"],
        "translated_instructions": startup["translated_instructions"],
        "execution_verified_instructions": startup["execution_verified_instructions"],
        "unresolved_direct_target_count": targets.len(), "targets": targets,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognized_and_missing_targets_preserve_order() {
        let startup = json!({"discovered_instructions": 9, "translated_instructions": 8,
            "execution_verified_instructions": 7, "unresolved_direct_targets": ["0x20", "16", "0x20"]});
        let ida = json!({"functions": [{"start": 16, "name": "sub_10", "instruction_count": 2,
            "direct_callees": [32, 1], "indirect_transfers": 3}]});
        let result = report(&startup, &ida).unwrap();
        assert_eq!(result, json!({"discovered_instructions": 9, "translated_instructions": 8,
            "execution_verified_instructions": 7, "unresolved_direct_target_count": 3, "targets": [
                {"address": "0x20", "recognized_function": false, "name": null, "instruction_count": null,
                 "direct_callees": [], "indirect_transfers": null},
                {"address": "16", "recognized_function": true, "name": "sub_10", "instruction_count": 2,
                 "direct_callees": ["0x00000020", "0x00000001"], "indirect_transfers": 3},
                {"address": "0x20", "recognized_function": false, "name": null, "instruction_count": null,
                 "direct_callees": [], "indirect_transfers": null}
            ]}));
    }
}
