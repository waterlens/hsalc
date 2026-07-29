//! Output formatting for the command-line client.
//!
//! The API deliberately accepts [`serde_json::Value`] rather than endpoint-specific
//! response types.  Mihomo-compatible controllers add fields over time, and keeping
//! formatting at the JSON boundary lets the CLI remain useful with newer cores.

use std::{
    fmt::Write as _,
    future::Future,
    io::{self, Write},
};

use anstyle::{AnsiColor, Style as AnsiStyle};
use anyhow::{Context, Result};
use clap::ValueEnum;
use serde_json::{Map, Value};
use tabled::{
    builder::Builder,
    settings::{Alignment, Padding, Style as TableStyle, Width},
};
use terminal_size::{Width as TerminalWidth, terminal_size_of};

const DEFAULT_OUTPUT_WIDTH: usize = 120;
const MIN_OUTPUT_WIDTH: usize = 40;
const MAX_OUTPUT_WIDTH: usize = 140;

/// The representation written to standard output.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
#[value(rename_all = "lower")]
pub enum OutputFormat {
    /// Human-readable, resource-aware tables.
    #[default]
    Table,
    /// Stable, pretty-printed JSON.
    Json,
    /// Stable YAML.
    Yaml,
    /// Scalars as text and structured values as compact JSON.
    Raw,
}

/// Controls ANSI styling for human-readable output.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
#[value(rename_all = "lower")]
pub enum ColorMode {
    /// Detect terminal support and honor standard color environment variables.
    #[default]
    Auto,
    /// Always emit styled output.
    Always,
    /// Never emit styled output.
    Never,
}

impl ColorMode {
    pub const fn choice(self) -> anstream::ColorChoice {
        match self {
            Self::Auto => anstream::ColorChoice::Auto,
            Self::Always => anstream::ColorChoice::Always,
            Self::Never => anstream::ColorChoice::Never,
        }
    }
}

/// Identifies the API resource being rendered in table mode.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ResourceKind {
    #[default]
    Generic,
    Status,
    Proxy,
    ProxyList,
    GroupList,
    ProxyProviderList,
    RuleProviderList,
    RuleList,
    ProfileList,
    ConnectionList,
    Dns,
    Config,
    Log,
    Traffic,
    Memory,
}

/// Controls rendering of command results.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Output {
    pub format: OutputFormat,
    pub quiet: bool,
    pub color: ColorMode,
}

impl Output {
    pub const fn new(format: OutputFormat, quiet: bool) -> Self {
        Self {
            format,
            quiet,
            color: ColorMode::Auto,
        }
    }

    pub const fn with_color(mut self, color: ColorMode) -> Self {
        self.color = color;
        self
    }

    pub async fn track<T, F>(&self, label: &str, command: &str, future: F) -> Result<T>
    where
        F: Future<Output = Result<T>>,
    {
        crate::progress::track(self, label, command, future).await
    }

    /// Track an operation that may read from or write directly to the terminal.
    ///
    /// Unlike [`Self::track`], this prints one status line before awaiting the
    /// operation and does not redraw it, so interactive child prompts remain
    /// visible.
    pub async fn track_interactive<T, F>(&self, label: &str, command: &str, future: F) -> Result<T>
    where
        F: Future<Output = Result<T>>,
    {
        crate::progress::track_interactive(self, label, command, future).await
    }

    /// Print an API response using the configured representation.
    pub fn print(&self, kind: ResourceKind, value: &Value) -> Result<()> {
        let rendered = if self.format == OutputFormat::Table {
            render_human(kind, value).render(true, terminal_width())
        } else {
            self.render(kind, value)?
        };
        self.write_rendered(&rendered)
    }

    /// Render an API response without writing it.  This is also useful to callers
    /// that need to compose output or test presentation.
    pub fn render(&self, kind: ResourceKind, value: &Value) -> Result<String> {
        match self.format {
            OutputFormat::Table => Ok(render_table(kind, value)),
            OutputFormat::Json => stable_json(value, true),
            OutputFormat::Yaml => stable_yaml(value),
            OutputFormat::Raw => stable_raw(value),
        }
    }

    /// Print one item from a streaming endpoint.
    ///
    /// JSON is emitted as NDJSON and YAML as a sequence of YAML documents, so each
    /// invocation remains independently parseable. Table streams use compact
    /// one-line event summaries for logs, traffic, and memory samples.
    pub fn print_stream_item(&self, kind: ResourceKind, value: &Value) -> Result<()> {
        let rendered = if self.format == OutputFormat::Table {
            stream_cell(kind, value).map_or_else(
                || render_human(kind, value).render(true, terminal_width()),
                |cell| cell.render(true),
            )
        } else {
            self.render_stream_item(kind, value)?
        };
        self.write_rendered(&rendered)
    }

    pub fn render_stream_item(&self, kind: ResourceKind, value: &Value) -> Result<String> {
        match self.format {
            OutputFormat::Json => stable_json(value, false),
            OutputFormat::Yaml => {
                let yaml = stable_yaml(value)?;
                Ok(format!("---\n{}", yaml.trim_end_matches('\n')))
            }
            OutputFormat::Raw => stable_raw(value),
            OutputFormat::Table => Ok(stream_cell(kind, value)
                .map_or_else(|| render_table(kind, value), |cell| cell.render(false))),
        }
    }

    /// Print a successful mutation result.  Machine formats use a stable envelope:
    /// `{ "action": ..., "details": ..., "ok": true }`.
    pub fn success(&self, action: &str, details: Option<&Value>) -> Result<()> {
        if self.quiet {
            return Ok(());
        }

        match self.format {
            OutputFormat::Json | OutputFormat::Yaml => {
                let mut envelope = Map::new();
                envelope.insert("ok".into(), Value::Bool(true));
                envelope.insert("action".into(), Value::String(action.to_owned()));
                if let Some(details) = details {
                    envelope.insert("details".into(), details.clone());
                }
                self.print(ResourceKind::Generic, &Value::Object(envelope))
            }
            OutputFormat::Table => {
                let summary = HumanCell::good(format!("✓ {action}")).render(true);
                let rendered = details.map_or(summary.clone(), |details| {
                    let details =
                        render_human(ResourceKind::Generic, details).render(true, terminal_width());
                    [summary, details].join("\n")
                });
                self.write_rendered(&rendered)
            }
            OutputFormat::Raw => {
                let mut rendered = action.to_owned();
                if let Some(details) = details {
                    let details = stable_raw(details)?;
                    if !details.is_empty() {
                        rendered.push('\n');
                        rendered.push_str(&details);
                    }
                }
                Self::write_text(&rendered)
            }
        }
    }

    /// Print an untyped HTTP response body.
    ///
    /// Raw mode preserves the bytes exactly.  Other modes decode JSON or YAML when
    /// possible and fall back to a UTF-8-lossy string, which keeps text endpoints
    /// usable without making their content type part of command dispatch.
    pub fn print_raw(&self, bytes: &[u8], content_type: Option<&str>) -> Result<()> {
        if self.format == OutputFormat::Raw {
            let stdout = io::stdout();
            let mut stdout = stdout.lock();
            stdout.write_all(bytes)?;
            stdout.flush()?;
            return Ok(());
        }

        let value = decode_body(bytes, content_type);
        self.print(ResourceKind::Generic, &value)
    }

    fn write_text(text: &str) -> Result<()> {
        let stdout = io::stdout();
        let mut stdout = stdout.lock();
        stdout.write_all(text.as_bytes())?;
        if !text.ends_with('\n') {
            stdout.write_all(b"\n")?;
        }
        stdout.flush()?;
        Ok(())
    }

    fn write_rendered(&self, text: &str) -> Result<()> {
        if self.format != OutputFormat::Table {
            return Self::write_text(text);
        }
        let mut stdout = anstream::AutoStream::new(io::stdout(), self.color.choice());
        stdout.write_all(text.as_bytes())?;
        if !text.ends_with('\n') {
            stdout.write_all(b"\n")?;
        }
        stdout.flush()?;
        Ok(())
    }
}

/// Return a recursively key-sorted clone of a JSON value.
///
/// `serde_json` can be compiled with its `preserve_order` feature by another crate
/// in the dependency graph.  Sorting explicitly keeps CLI output deterministic in
/// either configuration.
pub fn stable_value(value: &Value) -> Value {
    match value {
        Value::Object(object) => {
            let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
            keys.sort_unstable();
            let sorted = keys
                .into_iter()
                .map(|key| (key.to_owned(), stable_value(&object[key])))
                .collect();
            Value::Object(sorted)
        }
        Value::Array(items) => Value::Array(items.iter().map(stable_value).collect()),
        scalar => scalar.clone(),
    }
}

/// Serialize JSON with deterministic object-key ordering.
pub fn stable_json(value: &Value, pretty: bool) -> Result<String> {
    let value = stable_value(value);
    if pretty {
        serde_json::to_string_pretty(&value).context("failed to pretty-print JSON output")
    } else {
        serde_json::to_string(&value).context("failed to serialize JSON output")
    }
}

/// Serialize YAML with deterministic object-key ordering.
pub fn stable_yaml(value: &Value) -> Result<String> {
    serde_yaml::to_string(&stable_value(value)).context("failed to serialize YAML output")
}

/// Serialize a raw value. Strings are not quoted; compound values use compact,
/// deterministic JSON.
pub fn stable_raw(value: &Value) -> Result<String> {
    match value {
        Value::Null => Ok(String::new()),
        Value::String(value) => Ok(value.clone()),
        Value::Bool(value) => Ok(value.to_string()),
        Value::Number(value) => Ok(value.to_string()),
        Value::Array(_) | Value::Object(_) => stable_json(value, false),
    }
}

/// Format a byte count using IEC units.
#[allow(clippy::cast_precision_loss)]
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 7] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }

    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{} {}", trim_float(value), UNITS[unit])
}

fn trim_float(value: f64) -> String {
    let value = format!("{value:.2}");
    value.trim_end_matches('0').trim_end_matches('.').to_owned()
}

fn decode_body(bytes: &[u8], content_type: Option<&str>) -> Value {
    let content_type = content_type.unwrap_or_default().to_ascii_lowercase();
    let yaml_first = content_type.contains("yaml") || content_type.contains("yml");

    let decoded = if yaml_first {
        serde_yaml::from_slice::<Value>(bytes)
            .ok()
            .or_else(|| serde_json::from_slice::<Value>(bytes).ok())
    } else {
        serde_json::from_slice::<Value>(bytes)
            .ok()
            .or_else(|| serde_yaml::from_slice::<Value>(bytes).ok())
    };

    decoded.unwrap_or_else(|| Value::String(String::from_utf8_lossy(bytes).into_owned()))
}

fn render_table(kind: ResourceKind, value: &Value) -> String {
    render_human(kind, value).render(false, DEFAULT_OUTPUT_WIDTH)
}

fn render_human(kind: ResourceKind, value: &Value) -> HumanOutput {
    match kind {
        ResourceKind::Generic => generic_table(value),
        ResourceKind::Status => status_table(value),
        ResourceKind::Proxy => proxy_table(value, false),
        ResourceKind::ProxyList => proxy_table(value, true),
        ResourceKind::GroupList => group_table(value),
        ResourceKind::ProxyProviderList => proxy_provider_table(value),
        ResourceKind::RuleProviderList => rule_provider_table(value),
        ResourceKind::RuleList => rule_table(value),
        ResourceKind::ProfileList => profile_table(value),
        ResourceKind::ConnectionList => connection_table(value),
        ResourceKind::Dns => dns_table(value),
        ResourceKind::Config => config_table(value),
        ResourceKind::Log => log_table(value),
        ResourceKind::Traffic => traffic_table(value),
        ResourceKind::Memory => memory_table(value),
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum CellTone {
    #[default]
    Plain,
    Accent,
    Good,
    Warning,
    Bad,
    Muted,
}

impl CellTone {
    fn ansi_style(self) -> Option<AnsiStyle> {
        match self {
            Self::Plain => None,
            Self::Accent => Some(
                AnsiStyle::new()
                    .fg_color(Some(AnsiColor::Cyan.into()))
                    .bold(),
            ),
            Self::Good => Some(
                AnsiStyle::new()
                    .fg_color(Some(AnsiColor::Green.into()))
                    .bold(),
            ),
            Self::Warning => Some(
                AnsiStyle::new()
                    .fg_color(Some(AnsiColor::Yellow.into()))
                    .bold(),
            ),
            Self::Bad => Some(AnsiStyle::new().fg_color(Some(AnsiColor::Red.into()))),
            Self::Muted => Some(AnsiStyle::new().dimmed()),
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct HumanCell {
    text: String,
    tone: CellTone,
}

impl HumanCell {
    fn new(text: impl Into<String>, tone: CellTone) -> Self {
        Self {
            text: clean_cell(&text.into()),
            tone,
        }
    }

    fn plain(text: impl Into<String>) -> Self {
        Self::new(text, CellTone::Plain)
    }

    fn accent(text: impl Into<String>) -> Self {
        Self::new(text, CellTone::Accent)
    }

    fn good(text: impl Into<String>) -> Self {
        Self::new(text, CellTone::Good)
    }

    fn warning(text: impl Into<String>) -> Self {
        Self::new(text, CellTone::Warning)
    }

    fn bad(text: impl Into<String>) -> Self {
        Self::new(text, CellTone::Bad)
    }

    fn muted(text: impl Into<String>) -> Self {
        Self::new(text, CellTone::Muted)
    }

    fn render(&self, styled: bool) -> String {
        if !styled || self.text.is_empty() {
            return self.text.clone();
        }
        self.tone.ansi_style().map_or_else(
            || self.text.clone(),
            |style| format!("{style}{}{style:#}", self.text),
        )
    }
}

impl From<String> for HumanCell {
    fn from(value: String) -> Self {
        Self::plain(value)
    }
}

impl From<&str> for HumanCell {
    fn from(value: &str) -> Self {
        Self::plain(value)
    }
}

#[derive(Default)]
struct HumanTable {
    headers: Vec<String>,
    rows: Vec<Vec<HumanCell>>,
}

impl HumanTable {
    fn new(headers: &[&str]) -> Self {
        Self {
            headers: headers.iter().map(|header| clean_cell(header)).collect(),
            rows: Vec::new(),
        }
    }

    fn row<I, S>(&mut self, cells: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<HumanCell>,
    {
        self.rows.push(cells.into_iter().map(Into::into).collect());
    }

    fn render(self, styled: bool, width: usize) -> String {
        if self.headers.is_empty() {
            return String::new();
        }

        let Self { headers, mut rows } = self;
        if rows.is_empty() {
            let mut row = vec![HumanCell::muted("(none)")];
            row.resize_with(headers.len(), || HumanCell::muted(""));
            rows.push(row);
        }

        let mut builder = Builder::with_capacity(rows.len() + 1, headers.len());
        builder.push_record(
            headers
                .into_iter()
                .map(|header| HumanCell::accent(header).render(styled)),
        );
        for row in &rows {
            builder.push_record(row.iter().map(|cell| cell.render(styled)));
        }

        let mut table = builder.build();
        table
            .with(TableStyle::psql())
            .with(Padding::new(1, 1, 0, 0))
            .with(Alignment::left());
        table.with(Width::wrap(width).keep_words(true));
        trim_trailing_padding(&table.to_string())
    }
}

fn clean_cell(value: &str) -> String {
    let mut clean = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\r' => clean.push_str("\\r"),
            '\n' => clean.push_str("\\n"),
            '\t' => clean.push_str("\\t"),
            character if character.is_control() => {
                let _ = write!(clean, "\\u{{{:x}}}", u32::from(character));
            }
            character => clean.push(character),
        }
    }
    clean
}

#[derive(Default)]
struct HumanSection {
    title: Option<HumanCell>,
    fields: Vec<(HumanCell, HumanCell)>,
}

impl HumanSection {
    fn titled(title: impl Into<String>) -> Self {
        Self {
            title: Some(HumanCell::accent(title)),
            fields: Vec::new(),
        }
    }

    fn field(&mut self, label: impl Into<String>, value: HumanCell) {
        self.fields.push((HumanCell::muted(label), value));
    }

    fn render(self, styled: bool, width: usize) -> String {
        let Self { title, mut fields } = self;
        if fields.is_empty() {
            fields.push((HumanCell::muted("(none)"), HumanCell::muted("")));
        }

        let mut builder = Builder::with_capacity(fields.len(), 2);
        for (label, value) in &fields {
            builder.push_record([label.render(styled), value.render(styled)]);
        }
        let mut table = builder.build();
        table
            .with(TableStyle::blank())
            .with(Padding::new(1, 0, 0, 0))
            .with(Alignment::left());
        table.with(Width::wrap(width).keep_words(true));
        let body = trim_trailing_padding(&table.to_string());
        title.map_or(body.clone(), |title| {
            [title.render(styled), body].join("\n")
        })
    }
}

enum HumanOutput {
    Table(HumanTable),
    Sections(Vec<HumanSection>),
    Text(HumanCell),
}

impl HumanOutput {
    fn render(self, styled: bool, width: usize) -> String {
        match self {
            Self::Table(table) => table.render(styled, width),
            Self::Sections(sections) => sections
                .into_iter()
                .map(|section| section.render(styled, width))
                .collect::<Vec<_>>()
                .join("\n\n"),
            Self::Text(cell) => cell.render(styled),
        }
    }
}

impl From<HumanTable> for HumanOutput {
    fn from(table: HumanTable) -> Self {
        Self::Table(table)
    }
}

fn terminal_width() -> usize {
    terminal_size_of(io::stdout()).map_or(DEFAULT_OUTPUT_WIDTH, |(TerminalWidth(width), _)| {
        usize::from(width).clamp(MIN_OUTPUT_WIDTH, MAX_OUTPUT_WIDTH)
    })
}

fn trim_trailing_padding(rendered: &str) -> String {
    rendered
        .lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n")
}

fn generic_table(value: &Value) -> HumanOutput {
    match value {
        Value::Object(object) if object.is_empty() => HumanOutput::Text(HumanCell::muted("(none)")),
        Value::Object(object) => HumanOutput::Sections(object_sections(object)),
        Value::Array(items) if items.is_empty() => HumanOutput::Text(HumanCell::muted("(none)")),
        Value::Array(_) => {
            let mut section = HumanSection::default();
            collect_fields("", value, &mut section);
            HumanOutput::Sections(vec![section])
        }
        scalar => HumanOutput::Text(cell_for_value("value", scalar)),
    }
}

fn object_sections(object: &Map<String, Value>) -> Vec<HumanSection> {
    let mut summary = HumanSection::default();
    let mut sections = Vec::new();
    for (key, value) in sorted_object(object) {
        match value {
            Value::Object(_) | Value::Array(_) => {
                let mut section = HumanSection::titled(human_key(key).to_uppercase());
                collect_fields("", value, &mut section);
                sections.push(section);
            }
            scalar => summary.field(human_key(key), cell_for_value(key, scalar)),
        }
    }
    if !summary.fields.is_empty() {
        if sections.is_empty() {
            sections.push(summary);
        } else {
            summary.title = Some(HumanCell::accent("SUMMARY"));
            sections.insert(0, summary);
        }
    }
    sections
}

fn collect_fields(prefix: &str, value: &Value, section: &mut HumanSection) {
    match value {
        Value::Object(object) => {
            for (key, value) in sorted_object(object) {
                let label = joined_label(prefix, &human_key(key));
                match value {
                    Value::Object(_) | Value::Array(_) => collect_fields(&label, value, section),
                    scalar => section.field(label, cell_for_value(key, scalar)),
                }
            }
        }
        Value::Array(items) => {
            for (index, value) in items.iter().enumerate() {
                let label = joined_label(prefix, &(index + 1).to_string());
                match value {
                    Value::Object(_) | Value::Array(_) => collect_fields(&label, value, section),
                    scalar => section.field(label, cell_for_value(prefix, scalar)),
                }
            }
        }
        scalar => section.field(
            if prefix.is_empty() { "Value" } else { prefix },
            cell_for_value(prefix, scalar),
        ),
    }
}

fn joined_label(prefix: &str, label: &str) -> String {
    if prefix.is_empty() {
        label.to_owned()
    } else {
        format!("{prefix} · {label}")
    }
}

fn cell_for_value(key: &str, value: &Value) -> HumanCell {
    let text = human_scalar_for_key(key, value);
    let normalized = key
        .rsplit(['.', '·'])
        .next()
        .unwrap_or(key)
        .trim()
        .replace(['_', '-'], "")
        .to_ascii_lowercase();
    let tone = match value {
        Value::Null => CellTone::Muted,
        Value::Bool(value) => boolean_tone_for_key(&normalized, *value),
        Value::Number(number) if normalized == "code" && number.as_i64() == Some(0) => {
            CellTone::Good
        }
        Value::Number(_) if normalized == "code" => CellTone::Bad,
        Value::String(value) if normalized.ends_with("error") && !value.is_empty() => CellTone::Bad,
        _ => CellTone::Plain,
    };
    HumanCell::new(text, tone)
}

fn boolean_tone_for_key(key: &str, value: bool) -> CellTone {
    match key {
        "degraded" => {
            if value {
                CellTone::Warning
            } else {
                CellTone::Good
            }
        }
        "automaticstart" | "disabled" => {
            if value {
                CellTone::Warning
            } else {
                CellTone::Muted
            }
        }
        "alive" | "definitionpresent" | "installed" | "ok" | "present" | "ready" | "registered"
        | "running" | "valid" => {
            if value {
                CellTone::Good
            } else {
                CellTone::Bad
            }
        }
        _ => CellTone::Plain,
    }
}

fn human_key(key: &str) -> String {
    let key = clean_cell(key);
    let mut words = Vec::new();
    let mut current = String::new();
    let mut previous_lowercase = false;
    for character in key.chars() {
        if matches!(character, '_' | '-' | '.') {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            previous_lowercase = false;
            continue;
        }
        if character.is_ascii_uppercase() && previous_lowercase && !current.is_empty() {
            words.push(std::mem::take(&mut current));
        }
        previous_lowercase = character.is_ascii_lowercase() || character.is_ascii_digit();
        current.push(character);
    }
    if !current.is_empty() {
        words.push(current);
    }
    for word in &mut words {
        let lower = word.to_ascii_lowercase();
        *word = match lower.as_str() {
            "api" | "cpu" | "dns" | "geo" | "id" | "ip" | "pid" | "tls" | "tun" | "url" => {
                lower.to_ascii_uppercase()
            }
            _ => lower,
        };
    }
    let mut label = words.join(" ");
    if let Some(first) = label.get_mut(0..1) {
        first.make_ascii_uppercase();
    }
    label
}

fn human_scalar(value: &Value) -> String {
    match value {
        Value::Null => "—".to_owned(),
        Value::Bool(true) => "yes".to_owned(),
        Value::Bool(false) => "no".to_owned(),
        Value::Number(value) => value.to_string(),
        Value::String(value) => compact_human_text(value),
        Value::Array(_) | Value::Object(_) => display_value(value),
    }
}

fn human_scalar_for_key(key: &str, value: &Value) -> String {
    let timestamp_key = key.eq_ignore_ascii_case("at")
        || key.ends_with("At")
        || key.ends_with("_at")
        || key.ends_with("-at");
    if let Some(timestamp) = value.as_u64().filter(|_| timestamp_key) {
        return relative_timestamp(timestamp);
    }
    let normalized = key.replace(['_', '-', '.'], "").to_ascii_lowercase();
    let byte_count = normalized.contains("memory")
        || normalized.contains("download")
        || normalized.contains("upload")
        || normalized.ends_with("bytes")
        || normalized.ends_with("inuse")
        || normalized.ends_with("oslimit");
    if let Some(bytes) = value.as_u64().filter(|_| byte_count) {
        return format_bytes(bytes);
    }
    human_scalar(value)
}

fn relative_timestamp(timestamp: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    if timestamp <= now {
        format!("{} ago", compact_duration(now - timestamp))
    } else {
        format!("in {}", compact_duration(timestamp - now))
    }
}

fn compact_duration(seconds: u64) -> String {
    match seconds {
        0..=59 => format!("{seconds}s"),
        60..=3_599 => format!("{}m", seconds / 60),
        3_600..=86_399 => format!("{}h", seconds / 3_600),
        86_400..=2_592_000 => format!("{}d", seconds / 86_400),
        _ => format!("{}mo", seconds / 2_592_000),
    }
}

fn compact_human_text(value: &str) -> String {
    let mut value = clean_cell(value);
    if let Some(home) = std::env::var_os("HOME") {
        let home = home.to_string_lossy();
        if value == home {
            "~".clone_into(&mut value);
        } else if let Some(rest) = value
            .strip_prefix(home.as_ref())
            .and_then(|rest| rest.strip_prefix('/').or_else(|| rest.strip_prefix('\\')))
        {
            value = format!("~/{rest}");
        }
    }
    let separator = if value.contains('/') { '/' } else { '\\' };
    if value.contains(separator) {
        value = value
            .split(separator)
            .map(shorten_path_component)
            .collect::<Vec<_>>()
            .join(&separator.to_string());
    }
    shorten_middle(&value, 120)
}

fn shorten_path_component(component: &str) -> String {
    let bytes = component.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if !bytes[index].is_ascii_hexdigit() {
            index += 1;
            continue;
        }
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_hexdigit() {
            index += 1;
        }
        if index - start >= 40 {
            return format!(
                "{}{}…{}{}",
                &component[..start],
                &component[start..start + 12],
                &component[index - 8..index],
                &component[index..]
            );
        }
    }
    component.to_owned()
}

fn shorten_middle(value: &str, limit: usize) -> String {
    let length = value.chars().count();
    if length <= limit {
        return value.to_owned();
    }
    let left = limit.saturating_mul(2) / 3;
    let right = limit.saturating_sub(left + 1);
    let prefix: String = value.chars().take(left).collect();
    let suffix: String = value.chars().skip(length.saturating_sub(right)).collect();
    format!("{prefix}…{suffix}")
}

fn status_table(value: &Value) -> HumanOutput {
    generic_table(value)
}

fn proxy_table(value: &Value, list: bool) -> HumanOutput {
    let mut table = HumanTable::new(&["NAME", "TYPE", "SELECTED", "ALIVE", "UDP", "DELAY"]);
    if !list && value.get("proxies").is_none() {
        if let Value::Object(proxy) = value {
            add_proxy_row(
                &mut table,
                string_any(proxy, &["name"]).unwrap_or("-"),
                proxy,
            );
        }
        return table.into();
    }

    for (name, proxy) in named_collection(value, "proxies") {
        if let Value::Object(proxy) = proxy {
            add_proxy_row(&mut table, name, proxy);
        }
    }
    table.into()
}

fn add_proxy_row(table: &mut HumanTable, name: &str, proxy: &Map<String, Value>) {
    table.row([
        HumanCell::plain(name),
        text_any(proxy, &["type"]).into(),
        text_any(proxy, &["now", "selected"]).into(),
        boolean_cell(proxy, &["alive"], BooleanMeaning::Health),
        boolean_cell(proxy, &["udp"], BooleanMeaning::Feature),
        delay_value(proxy).into(),
    ]);
}

fn group_table(value: &Value) -> HumanOutput {
    let mut table = HumanTable::new(&["GROUP", "TYPE", "SELECTED", "NODES", "ALIVE", "DELAY"]);

    if let Some(groups) = value
        .get("proxies")
        .and_then(Value::as_array)
        .or_else(|| value.as_array())
    {
        let mut groups: Vec<&Map<String, Value>> =
            groups.iter().filter_map(Value::as_object).collect();
        groups.sort_unstable_by(|left, right| {
            string_any(left, &["name"])
                .unwrap_or_default()
                .cmp(string_any(right, &["name"]).unwrap_or_default())
        });
        for group in groups {
            add_group_row(
                &mut table,
                string_any(group, &["name"]).unwrap_or("-"),
                group,
            );
        }
        return table.into();
    }

    if let Some(group) = value.as_object().filter(|group| {
        group.contains_key("name") && (group.contains_key("all") || group.contains_key("now"))
    }) {
        add_group_row(
            &mut table,
            string_any(group, &["name"]).unwrap_or("-"),
            group,
        );
        return table.into();
    }

    for (name, group) in named_collection(value, "proxies") {
        let Value::Object(group) = group else {
            continue;
        };
        if !group.contains_key("all") && !group.contains_key("now") {
            continue;
        }
        add_group_row(&mut table, name, group);
    }
    table.into()
}

fn add_group_row(table: &mut HumanTable, name: &str, group: &Map<String, Value>) {
    table.row([
        HumanCell::plain(name),
        text_any(group, &["type"]).into(),
        text_any(group, &["now", "selected"]).into(),
        array_len_any(group, &["all", "proxies"]).into(),
        boolean_cell(group, &["alive"], BooleanMeaning::Health),
        delay_value(group).into(),
    ]);
}

fn profile_table(value: &Value) -> HumanOutput {
    let mut table = HumanTable::new(&["ACTIVE", "NAME", "KIND", "UPDATED", "SOURCE", "FILE"]);
    let Some(profiles) = value.as_array() else {
        return generic_table(value);
    };
    for profile in profiles {
        let Some(profile) = profile.as_object() else {
            continue;
        };
        table.row([
            if profile.get("active").and_then(Value::as_bool) == Some(true) {
                HumanCell::accent("●")
            } else {
                HumanCell::muted("")
            },
            text_any(profile, &["name"]).into(),
            text_any(profile, &["sourceKind"]).into(),
            text_any(profile, &["updatedAt"]).into(),
            text_any(profile, &["source"]).into(),
            text_any(profile, &["file"]).into(),
        ]);
    }
    table.into()
}

fn proxy_provider_table(value: &Value) -> HumanOutput {
    let mut table = HumanTable::new(&[
        "NAME",
        "TYPE",
        "VEHICLE",
        "UPDATED",
        "PROXIES",
        "ALIVE",
        "USED/TOTAL",
    ]);
    for (name, provider) in named_collection(value, "providers") {
        let Value::Object(provider) = provider else {
            continue;
        };
        table.row([
            HumanCell::plain(name),
            text_any(provider, &["type"]).into(),
            text_any(provider, &["vehicleType", "vehicle-type", "vehicle"]).into(),
            text_any(provider, &["updatedAt", "updated-at", "updated"]).into(),
            array_len_any(provider, &["proxies"]).into(),
            provider_alive_cell(provider),
            subscription_usage(provider).into(),
        ]);
    }
    table.into()
}

fn rule_provider_table(value: &Value) -> HumanOutput {
    let mut table = HumanTable::new(&[
        "NAME", "TYPE", "VEHICLE", "BEHAVIOR", "FORMAT", "UPDATED", "RULES",
    ]);
    for (name, provider) in named_collection(value, "providers") {
        let Value::Object(provider) = provider else {
            continue;
        };
        table.row([
            name.to_owned(),
            text_any(provider, &["type"]),
            text_any(provider, &["vehicleType", "vehicle-type", "vehicle"]),
            text_any(provider, &["behavior"]),
            text_any(provider, &["format"]),
            text_any(provider, &["updatedAt", "updated-at", "updated"]),
            count_any(provider, &["ruleCount", "rule-count", "size", "rules"]),
        ]);
    }
    table.into()
}

fn rule_table(value: &Value) -> HumanOutput {
    let mut table =
        HumanTable::new(&["#", "TYPE", "PAYLOAD", "POLICY", "DISABLED", "HITS", "SIZE"]);
    let rules = value
        .get("rules")
        .and_then(Value::as_array)
        .or_else(|| value.as_array());
    if let Some(rules) = rules {
        for (index, rule) in rules.iter().enumerate() {
            match rule {
                Value::Object(rule) => {
                    let extra = rule.get("extra").and_then(Value::as_object);
                    let rule_index = rule
                        .get("index")
                        .map_or_else(|| index.to_string(), display_value);
                    table.row([
                        rule_index.into(),
                        text_any(rule, &["type", "ruleType"]).into(),
                        text_any(rule, &["payload", "rulePayload"]).into(),
                        text_any(rule, &["proxy", "policy", "adapter"]).into(),
                        extra.map_or_else(
                            || HumanCell::muted("-"),
                            |extra| boolean_cell(extra, &["disabled"], BooleanMeaning::Disabled),
                        ),
                        extra.map_or_else(
                            || HumanCell::muted("-"),
                            |extra| count_any(extra, &["hitCount", "hit-count"]).into(),
                        ),
                        count_any(rule, &["size"]).into(),
                    ]);
                }
                Value::String(rule) => {
                    let parts: Vec<&str> = rule.splitn(3, ',').collect();
                    table.row([
                        index.to_string(),
                        parts.first().copied().unwrap_or("-").to_owned(),
                        parts.get(1).copied().unwrap_or("-").to_owned(),
                        parts.get(2).copied().unwrap_or("-").to_owned(),
                        "-".to_owned(),
                        "-".to_owned(),
                        "-".to_owned(),
                    ]);
                }
                other => table.row([
                    index.to_string(),
                    "-".to_owned(),
                    display_value(other),
                    "-".to_owned(),
                    "-".to_owned(),
                    "-".to_owned(),
                    "-".to_owned(),
                ]),
            }
        }
    }
    table.into()
}

fn connection_table(value: &Value) -> HumanOutput {
    let mut table = HumanTable::new(&[
        "ID",
        "HOST",
        "DESTINATION",
        "NETWORK",
        "RULE",
        "CHAIN",
        "UP",
        "DOWN",
        "START",
    ]);
    let connections = value
        .get("connections")
        .and_then(Value::as_array)
        .or_else(|| value.as_array());
    if let Some(connections) = connections {
        for connection in connections {
            let Value::Object(connection) = connection else {
                continue;
            };
            let metadata = connection.get("metadata").and_then(Value::as_object);
            let host = metadata
                .and_then(|m| value_any(m, &["host", "sourceIP", "source-ip"]))
                .map_or_else(|| "-".to_owned(), display_value);
            let destination = metadata.map_or_else(|| "-".to_owned(), destination);
            table.row([
                text_any(connection, &["id"]),
                host,
                destination,
                metadata
                    .and_then(|m| value_any(m, &["network", "type"]))
                    .map_or_else(|| "-".to_owned(), display_value),
                rule_description(connection),
                chain_value(connection),
                bytes_any(connection, &["upload", "uploadTotal", "up"]),
                bytes_any(connection, &["download", "downloadTotal", "down"]),
                text_any(connection, &["start"]),
            ]);
        }
    }
    table.into()
}

fn dns_table(value: &Value) -> HumanOutput {
    let mut table = HumanTable::new(&["SECTION", "NAME", "TYPE", "TTL", "DATA"]);
    let Some(object) = value.as_object() else {
        return generic_table(value);
    };

    let mut found = false;
    for key in ["Status", "TC", "RD", "RA", "AD", "CD"] {
        if let Some(value) = object.get(key) {
            found = true;
            table.row([
                "META".to_owned(),
                key.to_owned(),
                "-".to_owned(),
                "-".to_owned(),
                display_value(value),
            ]);
        }
    }
    for (section_name, keys) in [
        ("QUESTION", ["Question", "question"]),
        ("ANSWER", ["Answer", "answer"]),
        ("AUTHORITY", ["Authority", "authority"]),
        ("ADDITIONAL", ["Additional", "additional"]),
    ] {
        let entries = keys
            .iter()
            .find_map(|key| object.get(*key))
            .and_then(Value::as_array);
        if let Some(entries) = entries {
            for entry in entries {
                let Value::Object(entry) = entry else {
                    continue;
                };
                found = true;
                table.row([
                    section_name.to_owned(),
                    text_any(entry, &["name", "Name"]),
                    text_any(entry, &["type", "Type"]),
                    text_any(entry, &["TTL", "ttl"]),
                    text_any(entry, &["data", "Data"]),
                ]);
            }
        }
    }

    if found {
        table.into()
    } else {
        generic_table(value)
    }
}

fn config_table(value: &Value) -> HumanOutput {
    let mut table = HumanTable::new(&["SETTING", "VALUE"]);
    if let Value::Object(object) = value {
        let mut entries = Vec::new();
        flatten_object("", object, &mut entries);
        for (name, value) in entries {
            table.row([name, display_value(value)]);
        }
    } else {
        table.row(["value".to_owned(), display_value(value)]);
    }
    table.into()
}

fn log_table(value: &Value) -> HumanOutput {
    let mut table = HumanTable::new(&["LEVEL", "MESSAGE"]);
    if let Value::Object(log) = value {
        let level = text_any(log, &["type", "level"]);
        table.row([
            HumanCell::new(&level, log_tone(&level)),
            HumanCell::plain(text_any(log, &["payload", "message"])),
        ]);
    } else {
        table.row(["-".to_owned(), display_value(value)]);
    }
    table.into()
}

fn traffic_table(value: &Value) -> HumanOutput {
    let mut table = HumanTable::new(&["UPLOAD/S", "DOWNLOAD/S", "UP TOTAL", "DOWN TOTAL"]);
    if let Value::Object(traffic) = value {
        table.row([
            bytes_any(traffic, &["up", "upload"]),
            bytes_any(traffic, &["down", "download"]),
            bytes_any(traffic, &["upTotal", "uploadTotal"]),
            bytes_any(traffic, &["downTotal", "downloadTotal"]),
        ]);
    } else {
        table.row([
            "-".to_owned(),
            "-".to_owned(),
            "-".to_owned(),
            "-".to_owned(),
        ]);
    }
    table.into()
}

fn memory_table(value: &Value) -> HumanOutput {
    let mut table = HumanTable::new(&["IN USE", "OS LIMIT"]);
    if let Value::Object(memory) = value {
        table.row([
            bytes_any(memory, &["inuse", "inUse", "memory"]),
            bytes_any(memory, &["oslimit", "osLimit", "limit"]),
        ]);
    } else {
        table.row(["-".to_owned(), "-".to_owned()]);
    }
    table.into()
}

fn stream_cell(kind: ResourceKind, value: &Value) -> Option<HumanCell> {
    let object = value.as_object()?;
    match kind {
        ResourceKind::Log => {
            let level = text_any(object, &["type", "level"]);
            Some(HumanCell::new(
                format!(
                    "[{}] {}",
                    level.to_ascii_uppercase(),
                    text_any(object, &["payload", "message"])
                ),
                log_tone(&level),
            ))
        }
        ResourceKind::Traffic => {
            let mut summary = format!(
                "UP {}/s  DOWN {}/s",
                bytes_any(object, &["up", "upload"]),
                bytes_any(object, &["down", "download"])
            );
            if value_any(object, &["upTotal", "uploadTotal"]).is_some()
                || value_any(object, &["downTotal", "downloadTotal"]).is_some()
            {
                let _ = write!(
                    summary,
                    "  TOTAL {}/{}",
                    bytes_any(object, &["upTotal", "uploadTotal"]),
                    bytes_any(object, &["downTotal", "downloadTotal"])
                );
            }
            Some(HumanCell::plain(summary))
        }
        ResourceKind::Memory => Some(HumanCell::plain(format!(
            "IN USE {}  LIMIT {}",
            bytes_any(object, &["inuse", "inUse", "memory"]),
            bytes_any(object, &["oslimit", "osLimit", "limit"])
        ))),
        _ => None,
    }
}

fn log_tone(level: &str) -> CellTone {
    match level.to_ascii_lowercase().as_str() {
        "fatal" | "panic" | "error" => CellTone::Bad,
        "warn" | "warning" => CellTone::Warning,
        "debug" | "trace" => CellTone::Muted,
        _ => CellTone::Plain,
    }
}

fn named_collection<'a>(value: &'a Value, wrapper: &str) -> Vec<(&'a str, &'a Value)> {
    let object = value
        .get(wrapper)
        .and_then(Value::as_object)
        .or_else(|| value.as_object());
    object.map(sorted_object).unwrap_or_default()
}

fn sorted_object(object: &Map<String, Value>) -> Vec<(&str, &Value)> {
    let mut entries: Vec<_> = object
        .iter()
        .map(|(name, value)| (name.as_str(), value))
        .collect();
    entries.sort_unstable_by(|left, right| left.0.cmp(right.0));
    entries
}

fn flatten_object<'a>(
    prefix: &str,
    object: &'a Map<String, Value>,
    output: &mut Vec<(String, &'a Value)>,
) {
    for (key, value) in sorted_object(object) {
        let name = if prefix.is_empty() {
            key.to_owned()
        } else {
            format!("{prefix}.{key}")
        };
        if let Value::Object(nested) = value {
            if nested.is_empty() {
                output.push((name, value));
            } else {
                flatten_object(&name, nested, output);
            }
        } else {
            output.push((name, value));
        }
    }
}

fn display_value(value: &Value) -> String {
    match value {
        Value::Null => "-".to_owned(),
        Value::Bool(value) => value.to_string(),
        Value::Number(value) => value.to_string(),
        Value::String(value) => value.clone(),
        Value::Array(_) | Value::Object(_) => {
            stable_json(value, false).unwrap_or_else(|_| "<unprintable>".to_owned())
        }
    }
}

fn value_any<'a>(object: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a Value> {
    keys.iter().find_map(|key| object.get(*key))
}

fn string_any<'a>(object: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    value_any(object, keys).and_then(Value::as_str)
}

fn text_any(object: &Map<String, Value>, keys: &[&str]) -> String {
    value_any(object, keys).map_or_else(|| "-".to_owned(), display_value)
}

#[derive(Clone, Copy)]
enum BooleanMeaning {
    Health,
    Feature,
    Disabled,
}

fn boolean_cell(object: &Map<String, Value>, keys: &[&str], meaning: BooleanMeaning) -> HumanCell {
    match value_any(object, keys).and_then(Value::as_bool) {
        Some(true) => match meaning {
            BooleanMeaning::Health => HumanCell::good("yes"),
            BooleanMeaning::Feature => HumanCell::accent("yes"),
            BooleanMeaning::Disabled => HumanCell::warning("yes"),
        },
        Some(false) => match meaning {
            BooleanMeaning::Health => HumanCell::bad("no"),
            BooleanMeaning::Feature | BooleanMeaning::Disabled => HumanCell::muted("no"),
        },
        None => HumanCell::muted("-"),
    }
}

fn array_len_any(object: &Map<String, Value>, keys: &[&str]) -> String {
    value_any(object, keys)
        .and_then(Value::as_array)
        .map_or_else(|| "-".to_owned(), |items| items.len().to_string())
}

fn count_any(object: &Map<String, Value>, keys: &[&str]) -> String {
    let Some(value) = value_any(object, keys) else {
        return "-".to_owned();
    };
    match value {
        Value::Array(items) => items.len().to_string(),
        Value::Object(items) => items.len().to_string(),
        scalar => display_value(scalar),
    }
}

fn bytes_any(object: &Map<String, Value>, keys: &[&str]) -> String {
    let Some(value) = value_any(object, keys) else {
        return "-".to_owned();
    };
    if let Some(value) = value.as_u64() {
        return format_bytes(value);
    }
    if let Some(value) = value.as_i64() {
        return if value >= 0 {
            format_bytes(u64::try_from(value).unwrap_or_default())
        } else {
            format!("-{}", format_bytes(value.unsigned_abs()))
        };
    }
    if let Some(value) = value.as_f64() {
        return format!("{} B", trim_float(value));
    }
    display_value(value)
}

fn delay_value(proxy: &Map<String, Value>) -> String {
    if let Some(delay) =
        value_any(proxy, &["delay", "meanDelay", "mean-delay"]).and_then(Value::as_u64)
    {
        return format!("{delay} ms");
    }
    if let Some(delay) = proxy
        .get("history")
        .and_then(Value::as_array)
        .and_then(|history| history.iter().rev().find_map(Value::as_object))
        .and_then(|sample| value_any(sample, &["delay", "meanDelay"]))
        .and_then(Value::as_u64)
    {
        return format!("{delay} ms");
    }
    "-".to_owned()
}

fn provider_alive_cell(provider: &Map<String, Value>) -> HumanCell {
    if let Some(alive) = value_any(provider, &["alive"]).and_then(Value::as_bool) {
        return if alive {
            HumanCell::good("yes")
        } else {
            HumanCell::bad("no")
        };
    }
    let Some(proxies) = provider.get("proxies").and_then(Value::as_array) else {
        return HumanCell::muted("-");
    };
    let alive = proxies
        .iter()
        .filter_map(Value::as_object)
        .filter(|proxy| proxy.get("alive").and_then(Value::as_bool) == Some(true))
        .count();
    let text = format!("{alive}/{}", proxies.len());
    match (alive, proxies.len()) {
        (0, 0) => HumanCell::muted(text),
        (0, _) => HumanCell::bad(text),
        (alive, total) if alive == total => HumanCell::good(text),
        _ => HumanCell::warning(text),
    }
}

fn subscription_usage(provider: &Map<String, Value>) -> String {
    let Some(info) =
        value_any(provider, &["subscriptionInfo", "subscription-info"]).and_then(Value::as_object)
    else {
        return "-".to_owned();
    };
    let upload = value_any(info, &["Upload", "upload"])
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let download = value_any(info, &["Download", "download"])
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let total = value_any(info, &["Total", "total"]).and_then(Value::as_u64);
    total.map_or_else(
        || format_bytes(upload.saturating_add(download)),
        |total| {
            format!(
                "{}/{}",
                format_bytes(upload.saturating_add(download)),
                format_bytes(total)
            )
        },
    )
}

fn destination(metadata: &Map<String, Value>) -> String {
    let host = value_any(
        metadata,
        &["destinationIP", "destination-ip", "host", "destination"],
    )
    .map_or_else(|| "-".to_owned(), display_value);
    let Some(port) = value_any(metadata, &["destinationPort", "destination-port", "port"]) else {
        return host;
    };
    let port = display_value(port);
    if host == "-" {
        port
    } else if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn rule_description(connection: &Map<String, Value>) -> String {
    let rule = text_any(connection, &["rule"]);
    let payload = text_any(connection, &["rulePayload", "rule-payload"]);
    match (rule.as_str(), payload.as_str()) {
        ("-", "-") => "-".to_owned(),
        (rule, "-") => rule.to_owned(),
        ("-", payload) => payload.to_owned(),
        (rule, payload) => format!("{rule}({payload})"),
    }
}

fn chain_value(connection: &Map<String, Value>) -> String {
    let Some(chain) = value_any(connection, &["chains", "chain"]) else {
        return "-".to_owned();
    };
    match chain {
        Value::Array(items) => items
            .iter()
            .map(display_value)
            .collect::<Vec<_>>()
            .join(" -> "),
        value => display_value(value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn byte_units_are_readable() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1024), "1 KiB");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(1024 * 1024), "1 MiB");
    }

    #[test]
    fn json_keys_are_recursively_stable() {
        let input = json!({"z": {"d": 1, "a": 2}, "a": 0});
        assert_eq!(
            stable_json(&input, false).unwrap(),
            r#"{"a":0,"z":{"a":2,"d":1}}"#
        );
    }

    #[test]
    fn pretty_json_uses_multiline_serde_output() {
        let input = json!({"nested": {"enabled": true}});
        let rendered = stable_json(&input, true).unwrap();
        assert!(rendered.contains('\n'));
        assert!(rendered.contains("  \"nested\""));
        assert!(serde_json::from_str::<Value>(&rendered).is_ok());
    }

    #[test]
    fn proxy_table_extracts_latest_delay() {
        let input = json!({"proxies": {
            "node-b": {"type": "ss", "alive": false},
            "node-a": {"type": "vmess", "alive": true, "udp": true,
                "history": [{"delay": 42}]}
        }});
        let output = render_table(ResourceKind::ProxyList, &input);
        assert!(output.contains("node-a"));
        assert!(output.contains("42 ms"));
        assert!(output.find("node-a").unwrap() < output.find("node-b").unwrap());
    }

    #[test]
    fn rule_table_preserves_controller_indices() {
        let input = json!({"rules": [{
            "index": 42,
            "type": "DOMAIN",
            "payload": "example.test",
            "proxy": "Proxy",
            "size": -1,
            "extra": {"disabled": true, "hitCount": 7}
        }]});
        let output = render_table(ResourceKind::RuleList, &input);
        assert!(output.contains("42"));
        assert!(output.contains("yes"));
        assert!(output.contains('7'));
    }

    #[test]
    fn connection_ids_are_not_truncated() {
        let id = "01234567-89ab-cdef-0123-456789abcdef";
        let input = json!({"connections": [{
            "id": id,
            "metadata": {},
            "chains": []
        }]});
        assert!(render_table(ResourceKind::ConnectionList, &input).contains(id));
    }

    #[test]
    fn human_streams_escape_terminal_controls() {
        let output = Output::new(OutputFormat::Table, false)
            .render_stream_item(
                ResourceKind::Log,
                &json!({"type": "info", "payload": "safe\u{1b}[2Jtext"}),
            )
            .unwrap();
        assert!(!output.contains('\u{1b}'));
        assert!(output.contains("\\u{1b}"));
    }

    #[test]
    fn generic_documents_render_nested_values_as_sections() {
        let input = json!({
            "service": {
                "installed": false,
                "automaticStart": false,
                "definition": "/tmp/hsalc/service.plist"
            },
            "supervisor": {
                "running": false,
                "lastExit": {"code": 0, "signal": null}
            }
        });
        let rendered = render_table(ResourceKind::Generic, &input);
        assert!(rendered.contains("SERVICE\n"));
        assert!(rendered.contains("SUPERVISOR\n"));
        assert!(rendered.contains("Last exit · Code"));
        assert!(!rendered.contains("FIELD"));
        assert!(!rendered.contains("{\""));
        assert!(
            rendered
                .lines()
                .all(|line| line.trim_end().len() == line.len())
        );
    }

    #[test]
    fn human_styling_colors_sections_and_states() {
        let styled = render_human(
            ResourceKind::Generic,
            &json!({"service": {"running": true}}),
        )
        .render(true, DEFAULT_OUTPUT_WIDTH);
        assert!(styled.contains("\u{1b}["));
        assert!(styled.contains("SERVICE"));
        assert!(styled.contains("yes"));
    }
}
