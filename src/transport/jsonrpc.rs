use crate::approval::ApprovalRequest;
use serde_json::{json, Value};

#[derive(Debug)]
pub struct Call {
    pub session: Option<String>,
    pub client_id: Option<String>,
    pub id: Option<Value>,
    pub request: ApprovalRequest,
}
pub fn error(id: Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}
/// MCP uses individual messages. Reject batches rather than bypass inspection.
pub fn inspect(message: &Value) -> Result<Option<Call>, Value> {
    let id = message.get("id").cloned();
    let invalid = || error(id.clone().unwrap_or_default(), -32600, "Invalid Request");
    if message["jsonrpc"] != "2.0"
        || id
            .as_ref()
            .is_some_and(|v| !(v.is_string() || v.is_number() || v.is_null()))
    {
        return Err(error(Value::Null, -32600, "Invalid Request"));
    }
    let Some(method) = message["method"].as_str() else {
        if message.get("method").is_none()
            && id.is_some()
            && (message.get("result").is_some() ^ message.get("error").is_some())
        {
            return Ok(None);
        }
        return Err(invalid());
    };
    let params = &message["params"];
    let (tool, arguments) = match method {
        "tools/call" => {
            let name = params["name"]
                .as_str()
                .filter(|n| !n.is_empty())
                .ok_or_else(invalid)?;
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if !args.is_object() {
                return Err(invalid());
            }
            (name, args)
        }
        "resources/read" => {
            if !params["uri"].is_string() {
                return Err(invalid());
            }
            (method, params.clone())
        }
        _ => return Ok(None),
    };
    Ok(Some(Call {
        session: None,
        client_id: None,
        id,
        request: ApprovalRequest {
            tool: tool.into(),
            arguments,
            nonce: String::new(),
            exp_ns: 0,
            policy_hash: String::new(),
            server_id: String::new(),
            tool_schema_hash: String::new(),
            approval_challenge: String::new(),
        },
    }))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pass_through() {
        for method in ["initialize", "tools/list", "notifications/initialized"] {
            assert!(inspect(&json!({"jsonrpc":"2.0","method":method}))
                .unwrap()
                .is_none());
        }
        assert!(inspect(&json!({"jsonrpc":"2.0","id":1,"result":{}}))
            .unwrap()
            .is_none());
    }
    #[test]
    fn protected() {
        let mut m = json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"x"}});
        assert_eq!(inspect(&m).unwrap().unwrap().request.tool, "x");
        m["params"] = json!({"uri":"file:///x"});
        assert!(inspect(&m).is_err());
        m["method"] = json!("resources/read");
        assert_eq!(
            inspect(&m).unwrap().unwrap().request.arguments["uri"],
            "file:///x"
        );
        assert!(inspect(&json!([m])).is_err());
    }
}
