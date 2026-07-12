use std::time::Duration;

use anyhow::Result;
use reqwest::Method;
use serde_json::{Map, Value, json};

use crate::{
    cli::{
        DelayArgs, GroupArgs, GroupCommand, GroupDelayArgs, ProviderArgs, ProviderCommand,
        ProviderDelayArgs, ProxyArgs, ProxyCommand, ProxyProviderCommand, RuleArgs, RuleCommand,
        RuleListArgs, RuleProviderCommand,
    },
    client::ApiClient,
    output::{Output, ResourceKind},
};

pub async fn proxy(client: &ApiClient, output: &Output, args: ProxyArgs) -> Result<()> {
    match args.command {
        ProxyCommand::List(filter) => {
            let value = client.json(Method::GET, "/proxies", &[], None).await?;
            let value = filter_named_collection(value, "proxies", filter.r#match.as_deref());
            output.print(ResourceKind::ProxyList, &value)
        }
        ProxyCommand::Get { name } => {
            let path = format!("/proxies/{}", ApiClient::segment(&name));
            let value = client.json(Method::GET, &path, &[], None).await?;
            output.print(ResourceKind::Proxy, &value)
        }
        ProxyCommand::Select { group, node } => {
            let path = format!("/proxies/{}", ApiClient::segment(&group));
            let body = json!({ "name": node });
            let response = client.mutate(Method::PUT, &path, &[], Some(&body)).await?;
            let details = response.unwrap_or_else(|| {
                json!({
                    "group": group,
                    "node": body["name"],
                })
            });
            output.success("proxy.select", Some(&details))
        }
        ProxyCommand::Unselect { group } => {
            let path = format!("/proxies/{}", ApiClient::segment(&group));
            let response = client.mutate(Method::DELETE, &path, &[], None).await?;
            let details = response.unwrap_or_else(|| json!({ "group": group }));
            output.success("proxy.unselect", Some(&details))
        }
        ProxyCommand::Delay(args) => proxy_delay(client, output, args).await,
    }
}

async fn proxy_delay(client: &ApiClient, output: &Output, args: DelayArgs) -> Result<()> {
    let DelayArgs {
        name,
        url,
        timeout,
        expected,
    } = args;
    let path = format!("/proxies/{}/delay", ApiClient::segment(&name));
    let query = delay_query(url, timeout, expected);
    let value = client
        .json_with_timeout(
            Method::GET,
            &path,
            &query,
            None,
            delay_request_timeout(timeout),
        )
        .await?;
    output.print(ResourceKind::Generic, &value)
}

pub async fn group(client: &ApiClient, output: &Output, args: GroupArgs) -> Result<()> {
    match args.command {
        GroupCommand::List(filter) => {
            let value = client.json(Method::GET, "/group", &[], None).await?;
            let value = filter_named_collection(value, "proxies", filter.r#match.as_deref());
            output.print(ResourceKind::GroupList, &value)
        }
        GroupCommand::Get { name } => {
            let path = format!("/group/{}", ApiClient::segment(&name));
            let value = client.json(Method::GET, &path, &[], None).await?;
            output.print(ResourceKind::Proxy, &value)
        }
        GroupCommand::Delay(args) => group_delay(client, output, args).await,
    }
}

async fn group_delay(client: &ApiClient, output: &Output, args: GroupDelayArgs) -> Result<()> {
    let GroupDelayArgs {
        name,
        url,
        timeout,
        expected,
    } = args;
    let path = format!("/group/{}/delay", ApiClient::segment(&name));
    let query = delay_query(url, timeout, expected);
    let value = client
        .json_with_timeout(
            Method::GET,
            &path,
            &query,
            None,
            delay_request_timeout(timeout),
        )
        .await?;
    output.print(ResourceKind::Generic, &value)
}

pub async fn provider(client: &ApiClient, output: &Output, args: ProviderArgs) -> Result<()> {
    match args.command {
        ProviderCommand::Proxy(args) => match args.command {
            ProxyProviderCommand::List(filter) => {
                let value = client
                    .json(Method::GET, "/providers/proxies", &[], None)
                    .await?;
                let value = filter_named_collection(value, "providers", filter.r#match.as_deref());
                output.print(ResourceKind::ProxyProviderList, &value)
            }
            ProxyProviderCommand::Get { provider } => {
                let path = format!("/providers/proxies/{}", ApiClient::segment(&provider));
                let value = client.json(Method::GET, &path, &[], None).await?;
                output.print(ResourceKind::Generic, &value)
            }
            ProxyProviderCommand::Update { provider } => {
                let path = format!("/providers/proxies/{}", ApiClient::segment(&provider));
                let response = client.mutate(Method::PUT, &path, &[], None).await?;
                let details = response.unwrap_or_else(|| json!({ "provider": provider }));
                output.success("provider.proxy.update", Some(&details))
            }
            ProxyProviderCommand::Healthcheck { provider } => {
                let path = format!(
                    "/providers/proxies/{}/healthcheck",
                    ApiClient::segment(&provider)
                );
                let response = client.mutate(Method::GET, &path, &[], None).await?;
                let details = response.unwrap_or_else(|| json!({ "provider": provider }));
                output.success("provider.proxy.healthcheck", Some(&details))
            }
            ProxyProviderCommand::Node { provider, node } => {
                let path = format!(
                    "/providers/proxies/{}/{}",
                    ApiClient::segment(&provider),
                    ApiClient::segment(&node)
                );
                let value = client.json(Method::GET, &path, &[], None).await?;
                output.print(ResourceKind::Proxy, &value)
            }
            ProxyProviderCommand::Delay(args) => provider_delay(client, output, args).await,
        },
        ProviderCommand::Rule(args) => match args.command {
            RuleProviderCommand::List(filter) => {
                let value = client
                    .json(Method::GET, "/providers/rules", &[], None)
                    .await?;
                let value = filter_named_collection(value, "providers", filter.r#match.as_deref());
                output.print(ResourceKind::RuleProviderList, &value)
            }
            RuleProviderCommand::Update { provider } => {
                let path = format!("/providers/rules/{}", ApiClient::segment(&provider));
                let response = client.mutate(Method::PUT, &path, &[], None).await?;
                let details = response.unwrap_or_else(|| json!({ "provider": provider }));
                output.success("provider.rule.update", Some(&details))
            }
        },
    }
}

async fn provider_delay(
    client: &ApiClient,
    output: &Output,
    args: ProviderDelayArgs,
) -> Result<()> {
    let ProviderDelayArgs {
        provider,
        node,
        url,
        timeout,
        expected,
    } = args;
    let path = format!(
        "/providers/proxies/{}/{}/healthcheck",
        ApiClient::segment(&provider),
        ApiClient::segment(&node)
    );
    let query = delay_query(url, timeout, expected);
    let value = client
        .json_with_timeout(
            Method::GET,
            &path,
            &query,
            None,
            delay_request_timeout(timeout),
        )
        .await?;
    output.print(ResourceKind::Generic, &value)
}

pub async fn rule(client: &ApiClient, output: &Output, args: RuleArgs) -> Result<()> {
    match args.command {
        RuleCommand::List(filter) => {
            let value = client.json(Method::GET, "/rules", &[], None).await?;
            let value = filter_rules(value, &filter);
            output.print(ResourceKind::RuleList, &value)
        }
        RuleCommand::Disable { indices } => set_rules_disabled(client, output, indices, true).await,
        RuleCommand::Enable { indices } => set_rules_disabled(client, output, indices, false).await,
    }
}

async fn set_rules_disabled(
    client: &ApiClient,
    output: &Output,
    indices: Vec<u32>,
    disabled: bool,
) -> Result<()> {
    let body = Value::Object(
        indices
            .into_iter()
            .map(|index| (index.to_string(), Value::Bool(disabled)))
            .collect::<Map<_, _>>(),
    );
    let count = body.as_object().map_or(0, Map::len);
    let response = client
        .mutate(Method::PATCH, "/rules/disable", &[], Some(&body))
        .await?;
    let details = response.unwrap_or_else(|| {
        json!({
            "count": count,
            "indices": body,
        })
    });
    let action = if disabled {
        "rules.disable"
    } else {
        "rules.enable"
    };
    output.success(action, Some(&details))
}

fn delay_query(url: String, timeout: u32, expected: Option<String>) -> Vec<(&'static str, String)> {
    let mut query = vec![("url", url), ("timeout", timeout.to_string())];
    if let Some(expected) = expected {
        query.push(("expected", expected));
    }
    query
}

fn delay_request_timeout(timeout_milliseconds: u32) -> Duration {
    Duration::from_millis(u64::from(timeout_milliseconds)).saturating_add(Duration::from_secs(1))
}

fn filter_named_collection(mut value: Value, wrapper: &str, pattern: Option<&str>) -> Value {
    let Some(pattern) = pattern.map(str::to_lowercase) else {
        return value;
    };

    match &mut value {
        Value::Object(root) => {
            if let Some(collection) = root.get_mut(wrapper) {
                match collection {
                    Value::Object(collection) => retain_matching_named(collection, &pattern),
                    Value::Array(collection) => {
                        collection.retain(|item| json_matches(item, &pattern));
                    }
                    _ => {}
                }
            } else {
                retain_matching_named(root, &pattern);
            }
        }
        Value::Array(collection) => {
            collection.retain(|item| json_matches(item, &pattern));
        }
        _ => {}
    }
    value
}

fn retain_matching_named(collection: &mut Map<String, Value>, pattern: &str) {
    collection.retain(|name, item| text_matches(name, pattern) || json_matches(item, pattern));
}

fn filter_rules(mut value: Value, filter: &RuleListArgs) -> Value {
    let pattern = filter.r#match.as_deref().map(str::to_lowercase);
    let proxy = filter.proxy.as_deref().map(str::to_lowercase);
    let rule_type = filter.r#type.as_deref().map(str::to_lowercase);

    let keep = |rule: &Value| {
        pattern
            .as_deref()
            .is_none_or(|pattern| json_matches(rule, pattern))
            && proxy
                .as_deref()
                .is_none_or(|proxy| rule_field_matches(rule, "proxy", proxy))
            && rule_type
                .as_deref()
                .is_none_or(|rule_type| rule_field_matches(rule, "type", rule_type))
    };

    match &mut value {
        Value::Object(root) => {
            if let Some(rules) = root.get_mut("rules").and_then(Value::as_array_mut) {
                rules.retain(keep);
            }
        }
        Value::Array(rules) => rules.retain(keep),
        _ => {}
    }
    value
}

fn rule_field_matches(rule: &Value, field: &str, expected: &str) -> bool {
    if let Some(value) = rule.get(field) {
        return scalar_text(value).is_some_and(|value| value.to_lowercase() == expected);
    }

    let Some(rule) = rule.as_str() else {
        return false;
    };
    let value = if field == "type" {
        rule.split(',').next()
    } else {
        rule.rsplit(',').next()
    };
    value.is_some_and(|value| value.trim().to_lowercase() == expected)
}

fn json_matches(value: &Value, pattern: &str) -> bool {
    match value {
        Value::Null => text_matches("null", pattern),
        Value::Bool(value) => text_matches(if *value { "true" } else { "false" }, pattern),
        Value::Number(value) => text_matches(&value.to_string(), pattern),
        Value::String(value) => text_matches(value, pattern),
        Value::Array(values) => values.iter().any(|value| json_matches(value, pattern)),
        Value::Object(values) => values
            .iter()
            .any(|(key, value)| text_matches(key, pattern) || json_matches(value, pattern)),
    }
}

fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::Null => Some("null".to_owned()),
        Value::Bool(value) => Some(value.to_string()),
        Value::Number(value) => Some(value.to_string()),
        Value::String(value) => Some(value.clone()),
        Value::Array(_) | Value::Object(_) => None,
    }
}

fn text_matches(value: &str, pattern: &str) -> bool {
    value.to_lowercase().contains(pattern)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_filter_matches_names_keys_and_nested_values_without_case() {
        let value = json!({
            "proxies": {
                "Tokyo": { "type": "Shadowsocks", "history": [{ "delay": 32 }] },
                "Berlin": { "type": "WireGuard" }
            }
        });

        let by_name = filter_named_collection(value.clone(), "proxies", Some("TOK"));
        assert!(by_name["proxies"].get("Tokyo").is_some());
        assert!(by_name["proxies"].get("Berlin").is_none());

        let by_nested_value = filter_named_collection(value, "proxies", Some("shadow"));
        assert!(by_nested_value["proxies"].get("Tokyo").is_some());
        assert!(by_nested_value["proxies"].get("Berlin").is_none());
    }

    #[test]
    fn rule_filters_are_case_insensitive_and_combine() {
        let value = json!({
            "rules": [
                { "type": "DOMAIN-SUFFIX", "payload": "example.com", "proxy": "Proxy" },
                { "type": "MATCH", "payload": "", "proxy": "DIRECT" }
            ]
        });
        let filter = RuleListArgs {
            r#match: Some("EXAMPLE".to_owned()),
            proxy: Some("proxy".to_owned()),
            r#type: Some("domain-suffix".to_owned()),
        };

        let filtered = filter_rules(value, &filter);
        assert_eq!(filtered["rules"].as_array().unwrap().len(), 1);
    }
}
