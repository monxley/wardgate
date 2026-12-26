use anyhow::{ensure, Result};
use serde_json::Value;

const MAX_DEPTH: usize = 16;
const MAX_PROPERTIES: usize = 256;

/// Validate `arguments` against a pinned JSON Schema subset.
/// Unknown keywords are ignored; type, required, enum, maxLength and
/// `additionalProperties: false` are enforced. Missing schema denies.
pub fn validate(schema: &Value, arguments: &Value) -> Result<()> {
    ensure!(arguments.is_object(), "arguments must be an object");
    validate_at(schema, arguments, 0)
}

fn validate_at(schema: &Value, value: &Value, depth: usize) -> Result<()> {
    ensure!(depth <= MAX_DEPTH, "inputSchema exceeds maximum depth");
    if let Some(expected) = schema.get("type") {
        check_type(expected, value)?;
    }
    if let Some(allowed) = schema.get("enum").and_then(Value::as_array) {
        ensure!(
            allowed.iter().any(|item| item == value),
            "value is not in enum"
        );
    }
    if let Some(max) = schema.get("maxLength").and_then(Value::as_u64) {
        if let Some(text) = value.as_str() {
            ensure!((text.len() as u64) <= max, "string exceeds maxLength {max}");
        }
    }
    if value.is_object()
        || schema.get("properties").is_some()
        || schema.get("required").is_some()
        || schema.get("additionalProperties").is_some()
    {
        let object = value
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("expected object for schema properties"))?;
        ensure!(
            object.len() <= MAX_PROPERTIES,
            "too many argument properties"
        );
        if let Some(required) = schema.get("required").and_then(Value::as_array) {
            for key in required {
                let Some(name) = key.as_str() else {
                    anyhow::bail!("required entries must be strings");
                };
                ensure!(
                    object.contains_key(name),
                    "missing required argument {name}"
                );
            }
        }
        let properties = schema.get("properties").and_then(Value::as_object);
        let additional = schema.get("additionalProperties");
        let deny_extra =
            additional == Some(&Value::Bool(false)) || additional.is_none() && properties.is_some();
        for (key, child) in object {
            if let Some(prop) = properties.and_then(|p| p.get(key)) {
                validate_at(prop, child, depth + 1)?;
            } else if deny_extra {
                anyhow::bail!("unexpected argument {key}");
            } else if let Some(extra) = additional.filter(|v| v.is_object()) {
                validate_at(extra, child, depth + 1)?;
            }
        }
    }
    if let Some(items) = schema.get("items") {
        if let Some(array) = value.as_array() {
            for item in array {
                validate_at(items, item, depth + 1)?;
            }
        }
    }
    Ok(())
}

fn check_type(expected: &Value, value: &Value) -> Result<()> {
    let ok = match expected {
        Value::String(name) => type_matches(name, value),
        Value::Array(names) => names
            .iter()
            .filter_map(Value::as_str)
            .any(|name| type_matches(name, value)),
        _ => false,
    };
    ensure!(ok, "argument type mismatch");
    Ok(())
}

fn type_matches(name: &str, value: &Value) -> bool {
    match name {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "number" => value.is_number(),
        "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn schema() -> Value {
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["path"],
            "properties": {
                "path": {"type": "string", "maxLength": 8},
                "mode": {"type": "string", "enum": ["r", "w"]}
            }
        })
    }

    #[test]
    fn accepts_valid_and_rejects_extra_missing_enum_and_length() {
        validate(&schema(), &json!({"path": "/data", "mode": "r"})).unwrap();
        assert!(validate(&schema(), &json!({"mode": "r"})).is_err());
        assert!(validate(&schema(), &json!({"path": "/data", "extra": 1})).is_err());
        assert!(validate(&schema(), &json!({"path": "/data", "mode": "x"})).is_err());
        assert!(validate(&schema(), &json!({"path": "/too/long/path"})).is_err());
        assert!(validate(&schema(), &json!({"path": 1})).is_err());
    }
}
