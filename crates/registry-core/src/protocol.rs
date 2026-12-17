use serde_json::{json, Value};
pub fn error(code: &str, message: &str) -> Value {
    json!({"code":code,"message":message})
}
pub fn key(payload: &Value) -> Result<&str, String> {
    payload
        .get("key")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing key".into())
}
