use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value};
use tokio::io::AsyncReadExt;

use crate::failure;

/// Read JSON or YAML supplied inline, from @PATH, or from @- (stdin).
pub async fn data_argument(value: &str) -> Result<Value> {
    if let Some(path) = value.strip_prefix('@') {
        return data_file(Path::new(path)).await;
    }
    parse_document(value)
}

/// Read and parse a JSON/YAML file. A path of `-` reads stdin.
pub async fn data_file(path: &Path) -> Result<Value> {
    let bytes = read_file_or_stdin(path).await?;
    let text = String::from_utf8(bytes).context("input is not valid UTF-8")?;
    parse_document(&text)
        .with_context(|| format!("failed to parse input from {}", display_path(path)))
}

pub async fn config_patch(
    data: Option<&str>,
    file: Option<&PathBuf>,
    assignments: &[String],
) -> Result<Value> {
    let value = if let Some(data) = data {
        data_argument(data).await?
    } else if let Some(file) = file {
        data_file(file).await?
    } else {
        assignments_value(assignments)?
    };
    if !value.is_object() {
        bail!("configuration patch must be a JSON/YAML object");
    }
    Ok(value)
}

pub fn parse_document(text: &str) -> Result<Value> {
    if text.trim().is_empty() {
        bail!("input is empty");
    }
    serde_json::from_str(text)
        .map_err(anyhow::Error::new)
        .or_else(|json_error| {
            serde_yaml::from_str(text).map_err(|yaml_error| {
                failure::aggregate(
                    "input is neither valid JSON nor valid YAML",
                    anyhow::Error::new(yaml_error).context("YAML parser rejected the input"),
                    [("parsing the input as JSON", json_error)],
                )
            })
        })
}

/// Parse a command-line scalar. Unquoted plain strings remain strings.
pub fn parse_scalar(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_owned()))
}

pub fn assignments_value(assignments: &[String]) -> Result<Value> {
    let mut root = Map::new();
    for assignment in assignments {
        let (key, raw_value) = assignment
            .split_once('=')
            .with_context(|| format!("invalid assignment `{assignment}`; expected KEY=VALUE"))?;
        if key.is_empty() {
            bail!("assignment key must not be empty");
        }
        insert_dotted(&mut root, key, parse_scalar(raw_value))?;
    }
    Ok(Value::Object(root))
}

fn insert_dotted(root: &mut Map<String, Value>, key: &str, value: Value) -> Result<()> {
    let parts: Vec<&str> = key.split('.').collect();
    if parts.iter().any(|part| part.is_empty()) {
        bail!("invalid dotted key `{key}`");
    }
    insert_parts(root, &parts, value, key)
}

fn insert_parts(
    current: &mut Map<String, Value>,
    parts: &[&str],
    value: Value,
    full_key: &str,
) -> Result<()> {
    let (head, tail) = parts
        .split_first()
        .context("assignment key has no path components")?;
    if tail.is_empty() {
        if current.insert((*head).to_owned(), value).is_some() {
            bail!("duplicate assignment for `{full_key}`");
        }
        return Ok(());
    }
    let child = current
        .entry((*head).to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let child = child
        .as_object_mut()
        .with_context(|| format!("`{head}` is both a value and an object in assignments"))?;
    insert_parts(child, tail, value, full_key)
}

pub fn query_pairs(values: &[String]) -> Result<Vec<(String, String)>> {
    values
        .iter()
        .map(|pair| {
            let (key, value) = pair
                .split_once('=')
                .with_context(|| format!("invalid query `{pair}`; expected KEY=VALUE"))?;
            if key.is_empty() {
                bail!("query key must not be empty");
            }
            Ok((key.to_owned(), value.to_owned()))
        })
        .collect()
}

pub async fn read_file_or_stdin(path: &Path) -> Result<Vec<u8>> {
    if path == Path::new("-") {
        let mut bytes = Vec::new();
        tokio::io::stdin()
            .read_to_end(&mut bytes)
            .await
            .context("failed to read stdin")?;
        return Ok(bytes);
    }
    tokio::fs::read(path)
        .await
        .with_context(|| format!("failed to read {}", path.display()))
}

fn display_path(path: &Path) -> String {
    if path == Path::new("-") {
        "stdin".to_owned()
    } else {
        path.display().to_string()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn dotted_assignments_create_nested_objects_and_scalars() {
        let value = assignments_value(&[
            "mode=rule".into(),
            "tun.enable=true".into(),
            "tun.mtu=9000".into(),
            "allow-lan=false".into(),
        ])
        .unwrap();
        assert_eq!(
            value,
            json!({
                "mode": "rule",
                "tun": {"enable": true, "mtu": 9000},
                "allow-lan": false
            })
        );
    }

    #[test]
    fn assignments_reject_scalar_object_conflicts() {
        let error = assignments_value(&["tun=true".into(), "tun.enable=true".into()])
            .unwrap_err()
            .to_string();
        assert!(error.contains("both a value and an object"));
    }

    #[test]
    fn yaml_documents_are_accepted() {
        assert_eq!(
            parse_document("mode: rule\ntun:\n  enable: true\n").unwrap(),
            json!({"mode": "rule", "tun": {"enable": true}})
        );
    }
}
