use anyhow::Result;
use reqwest::Method;
use serde_json::{Value, json};

use crate::{
    cli::{ConfigArgs, ConfigCommand, ModeCommand},
    client::ApiClient,
    input,
    output::{Output, ResourceKind},
};

pub async fn config(client: &ApiClient, output: &Output, args: ConfigArgs) -> Result<()> {
    match args.command {
        ConfigCommand::Show => {
            let value = redact_config(client.json(Method::GET, "/configs", &[], None).await?);
            output.print(ResourceKind::Config, &value)
        }
        ConfigCommand::Patch(args) => {
            let patch =
                input::config_patch(args.data.as_deref(), args.file.as_ref(), &args.set).await?;
            client
                .mutate(Method::PATCH, "/configs", &[], Some(&patch))
                .await?;
            output.success("config.patch", Some(&redact_config(patch)))
        }
        ConfigCommand::Reload(args) => {
            let details = json!({
                "path": args.path,
                "force": args.force,
                "payloadBytes": args.payload.len(),
            });
            let body = json!({"path": args.path, "payload": args.payload});
            client
                .mutate(
                    Method::PUT,
                    "/configs",
                    &[("force", args.force.to_string())],
                    Some(&body),
                )
                .await?;
            output.success("config.reload", Some(&details))
        }
        ConfigCommand::Mode(args) => match args.command {
            ModeCommand::Get => {
                let config = client.json(Method::GET, "/configs", &[], None).await?;
                let value = json!({"mode": config.get("mode").cloned().unwrap_or(Value::Null)});
                output.print(ResourceKind::Config, &value)
            }
            ModeCommand::Set { mode } => {
                let body = json!({"mode": mode.as_str()});
                client
                    .mutate(Method::PATCH, "/configs", &[], Some(&body))
                    .await?;
                output.success("mode.set", Some(&body))
            }
        },
        ConfigCommand::GeoUpdate(args) => {
            let details = json!({"path": args.path, "payloadBytes": args.payload.len()});
            let body = json!({"path": args.path, "payload": args.payload});
            client
                .mutate(Method::POST, "/configs/geo", &[], Some(&body))
                .await?;
            output.success("config.geo-update", Some(&details))
        }
    }
}

fn redact_config(mut value: Value) -> Value {
    redact_value(&mut value);
    value
}

fn redact_value(value: &mut Value) {
    match value {
        Value::Object(object) => {
            for (key, value) in object {
                let normalized = key.to_ascii_lowercase();
                if matches!(
                    normalized.as_str(),
                    "secret"
                        | "password"
                        | "token"
                        | "authorization"
                        | "authentication"
                        | "private-key"
                        | "privatekey"
                ) {
                    *value = Value::String("[redacted]".into());
                } else {
                    redact_value(value);
                }
            }
        }
        Value::Array(values) => {
            for value in values {
                redact_value(value);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn config_secrets_are_redacted_recursively() {
        assert_eq!(
            redact_config(json!({
                "secret": "one",
                "nested": {"private-key": "two", "safe": true},
                "authentication": ["user:password"]
            })),
            json!({
                "secret": "[redacted]",
                "nested": {"private-key": "[redacted]", "safe": true},
                "authentication": "[redacted]"
            })
        );
    }
}
