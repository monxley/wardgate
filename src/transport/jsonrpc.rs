use crate::approval::ApprovalRequest;
use serde_json::{json, Value};

#[derive(Debug)]
pub struct Call {
    pub session: Option<String>,
    pub client_id: Option<String>,
    pub id: Option<Value>,
    pub request: ApprovalRequest,
}

#[derive(Debug)]
pub enum Frame {
    Response,
    Lifecycle,
    Call(Box<Call>),
    Unknown { method: String, id: Option<Value> },
}

pub fn error(id: Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

pub fn method_denied(id: Value, method: &str) -> Value {
    error(
        id,
        -32001,
        &format!("method {method} denied by wardgate policy; allow it via methods_allow"),
    )
}

pub fn lifecycle_method(method: &str) -> bool {
    matches!(
        method,
        "initialize"
            | "ping"
            | "tools/list"
            | "resources/list"
            | "resources/templates/list"
            | "prompts/list"
            | "logging/setLevel"
    )
}

pub fn lifecycle_notification(method: &str) -> bool {
    matches!(
        method,
        "notifications/initialized"
            | "notifications/cancelled"
            | "notifications/progress"
            | "notifications/roots/list_changed"
            | "notifications/message"
            | "notifications/resources/updated"
            | "notifications/resources/list_changed"
            | "notifications/tools/list_changed"
            | "notifications/prompts/list_changed"
    )
}

/// MCP uses individual messages. Reject batches rather than bypass inspection.
pub fn inspect(message: &Value) -> Result<Frame, Value> {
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
            return Ok(Frame::Response);
        }
        return Err(invalid());
    };
    let params = &message["params"];
    let call = |tool: String, arguments: Value| {
        Frame::Call(Box::new(Call {
            session: None,
            client_id: None,
            id: id.clone(),
            request: ApprovalRequest {
                tool,
                arguments,
                nonce: String::new(),
                exp_ns: 0,
                policy_hash: String::new(),
                server_id: String::new(),
                tool_schema_hash: String::new(),
                approval_challenge: String::new(),
            },
        }))
    };
    match method {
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
            Ok(call(name.to_owned(), args))
        }
        "resources/read" => {
            if !params["uri"].is_string() {
                return Err(invalid());
            }
            Ok(call(method.to_owned(), params.clone()))
        }
        "prompts/get" => {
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
            Ok(call(format!("prompt:{name}"), args))
        }
        "completion/complete" => {
            let name = params
                .pointer("/ref/name")
                .and_then(Value::as_str)
                .or_else(|| params.pointer("/ref/uri").and_then(Value::as_str))
                .or_else(|| params["name"].as_str())
                .filter(|n| !n.is_empty())
                .ok_or_else(invalid)?;
            Ok(call(format!("completion:{name}"), params.clone()))
        }
        other if lifecycle_method(other) => Ok(Frame::Lifecycle),
        other if lifecycle_notification(other) && id.is_none() => Ok(Frame::Lifecycle),
        other => Ok(Frame::Unknown {
            method: other.to_owned(),
            id,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pass_through() {
        for method in [
            "initialize",
            "tools/list",
            "notifications/initialized",
            "ping",
        ] {
            assert!(matches!(
                inspect(&json!({"jsonrpc":"2.0","method":method})).unwrap(),
                Frame::Lifecycle
            ));
        }
        assert!(matches!(
            inspect(&json!({"jsonrpc":"2.0","id":1,"result":{}})).unwrap(),
            Frame::Response
        ));
    }
    #[test]
    fn protected() {
        let mut m = json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"x"}});
        match inspect(&m).unwrap() {
            Frame::Call(call) => assert_eq!(call.request.tool, "x"),
            other => panic!("{other:?}"),
        }
        m["params"] = json!({"uri":"file:///x"});
        assert!(inspect(&m).is_err());
        m["method"] = json!("resources/read");
        match inspect(&m).unwrap() {
            Frame::Call(call) => assert_eq!(call.request.arguments["uri"], "file:///x"),
            other => panic!("{other:?}"),
        }
        assert!(inspect(&json!([m])).is_err());
        match inspect(
            &json!({"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"review"}}),
        )
        .unwrap()
        {
            Frame::Call(call) => assert_eq!(call.request.tool, "prompt:review"),
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            inspect(&json!({"jsonrpc":"2.0","id":1,"method":"resources/subscribe","params":{"uri":"file:///x"}}))
                .unwrap(),
            Frame::Unknown { .. }
        ));
        assert!(matches!(
            inspect(&json!({"jsonrpc":"2.0","id":1,"method":"notifications/initialized"})).unwrap(),
            Frame::Unknown { .. }
        ));
        assert!(matches!(
            inspect(&json!({"jsonrpc":"2.0","method":"notifications/cancelled"})).unwrap(),
            Frame::Lifecycle
        ));
        assert!(matches!(
            inspect(&json!({"jsonrpc":"2.0","method":"notifications/custom"})).unwrap(),
            Frame::Unknown { .. }
        ));
    }
}
