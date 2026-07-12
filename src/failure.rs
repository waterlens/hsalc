use std::{error::Error as StdError, fmt};

use anyhow::Error;

#[derive(Debug)]
pub struct RelatedFailure {
    label: String,
    error: Error,
}

impl RelatedFailure {
    pub fn label(&self) -> &str {
        &self.label
    }

    pub const fn error(&self) -> &Error {
        &self.error
    }
}

#[derive(Debug)]
pub struct OperationFailure {
    summary: String,
    primary: Error,
    related: Vec<RelatedFailure>,
}

impl OperationFailure {
    pub fn related(&self) -> &[RelatedFailure] {
        &self.related
    }
}

impl fmt::Display for OperationFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.summary)
    }
}

impl StdError for OperationFailure {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(self.primary.as_ref())
    }
}

pub fn aggregate<I, L>(summary: impl Into<String>, primary: Error, related: I) -> Error
where
    I: IntoIterator<Item = (L, Error)>,
    L: Into<String>,
{
    let related = related
        .into_iter()
        .map(|(label, error)| RelatedFailure {
            label: label.into(),
            error,
        })
        .collect();
    Error::new(OperationFailure {
        summary: summary.into(),
        primary,
        related,
    })
}

#[cfg(test)]
mod tests {
    use anyhow::anyhow;

    use super::*;

    #[test]
    fn aggregate_keeps_primary_and_related_chains() {
        let primary = anyhow!("primary root").context("primary context");
        let related = anyhow!("related root").context("related context");
        let error = aggregate("operation failed", primary, [("cleanup", related)]);
        let failure = error.downcast_ref::<OperationFailure>().unwrap();

        assert_eq!(failure.to_string(), "operation failed");
        assert_eq!(failure.source().unwrap().to_string(), "primary context");
        assert_eq!(failure.related()[0].label(), "cleanup");
        assert_eq!(
            failure.related()[0]
                .error()
                .chain()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["related context", "related root"]
        );
    }
}
