use crate::flow::{ExpiredFlowCsvSink, ExpiredFlowEvent};
use crate::jsonl::JsonlSink;
use serde::Serialize;
use std::path::Path;

#[derive(Debug)]
pub struct AlertJsonlSink {
    sink: JsonlSink,
}

impl AlertJsonlSink {
    pub fn open(path: &Path) -> Result<Self, std::io::Error> {
        Ok(AlertJsonlSink {
            sink: JsonlSink::new(path).map_err(|err| {
                std::io::Error::new(
                    err.kind(),
                    format!("failed to open alerts jsonl '{}': {}", path.display(), err),
                )
            })?,
        })
    }

    pub fn write_alert<T: Serialize>(&mut self, alert: &T) -> Result<(), std::io::Error> {
        self.sink.write(alert).map_err(|err| {
            std::io::Error::new(err.kind(), format!("alert write error: {}", err))
        })?;
        self.sink.flush().map_err(|err| {
            std::io::Error::new(err.kind(), format!("alert flush error: {}", err))
        })?;
        Ok(())
    }
}

#[derive(Debug)]
pub struct ExpiredFlowSinks {
    jsonl: Option<JsonlSink>,
    csv: Option<ExpiredFlowCsvSink>,
    errors: Vec<String>,
}

impl ExpiredFlowSinks {
    pub fn open(jsonl: Option<&Path>, csv: Option<&Path>) -> Self {
        let mut errors = Vec::new();
        ExpiredFlowSinks {
            jsonl: open_optional_sink(jsonl, "expired flows jsonl", &mut errors, JsonlSink::new),
            csv: open_optional_sink(
                csv,
                "expired flows csv",
                &mut errors,
                ExpiredFlowCsvSink::new,
            ),
            errors,
        }
    }

    pub fn enabled(&self) -> bool {
        self.jsonl.is_some() || self.csv.is_some()
    }

    pub fn write_events(&mut self, events: &[ExpiredFlowEvent]) -> Result<(), std::io::Error> {
        if events.is_empty() {
            return Ok(());
        }

        // Always try both outputs, returning the first error after recording each failure.
        let jsonl = write_batch(
            &mut self.jsonl,
            events,
            "expired flows jsonl",
            &mut self.errors,
            JsonlSink::write,
            JsonlSink::flush,
        );
        let csv = write_batch(
            &mut self.csv,
            events,
            "expired flows csv",
            &mut self.errors,
            ExpiredFlowCsvSink::write,
            ExpiredFlowCsvSink::flush,
        );
        jsonl.and(csv)
    }

    fn take_errors(&mut self) -> Vec<String> {
        std::mem::take(&mut self.errors)
    }
}

#[derive(Debug)]
pub struct OutputSinks {
    pub alerts_jsonl: Option<AlertJsonlSink>,
    pub expired_flows: ExpiredFlowSinks,
    errors: Vec<String>,
}

impl OutputSinks {
    pub fn open(
        alerts_jsonl: Option<&Path>,
        expired_flows_jsonl: Option<&Path>,
        expired_flows_csv: Option<&Path>,
    ) -> Self {
        let mut errors = Vec::new();
        let alerts_jsonl = alerts_jsonl.and_then(|path| {
            AlertJsonlSink::open(path)
                .inspect_err(|err| {
                    errors.push(err.to_string());
                    tracing::warn!(error = %err, "alerts jsonl disabled");
                })
                .ok()
        });

        OutputSinks {
            alerts_jsonl,
            expired_flows: ExpiredFlowSinks::open(expired_flows_jsonl, expired_flows_csv),
            errors,
        }
    }

    pub fn emit_expired_flows(&self) -> bool {
        self.expired_flows.enabled()
    }

    pub fn write_alert<T: Serialize>(&mut self, alert: &T) -> Result<(), std::io::Error> {
        if let Some(sink) = self.alerts_jsonl.as_mut()
            && let Err(err) = sink.write_alert(alert)
        {
            self.errors
                .push(format!("alerts jsonl output error: {err}"));
            tracing::warn!(error = %err, "alerts jsonl disabled after write error");
            self.alerts_jsonl = None;
            return Err(err);
        }
        Ok(())
    }

    pub fn write_expired_flows(
        &mut self,
        events: &[ExpiredFlowEvent],
    ) -> Result<(), std::io::Error> {
        self.expired_flows.write_events(events)
    }

    pub fn take_errors(&mut self) -> Vec<String> {
        let mut errors = std::mem::take(&mut self.errors);
        errors.extend(self.expired_flows.take_errors());
        errors
    }
}

fn open_optional_sink<T>(
    path: Option<&Path>,
    label: &str,
    errors: &mut Vec<String>,
    open: impl FnOnce(&Path) -> std::io::Result<T>,
) -> Option<T> {
    let path = path?;
    open(path)
        .inspect_err(|err| {
            errors.push(format!("failed to open {label} '{}': {err}", path.display()));
            tracing::warn!(error = %err, path = %path.display(), "failed to open {label}; output disabled");
        })
        .ok()
}

fn write_batch<T>(
    output: &mut Option<T>,
    events: &[ExpiredFlowEvent],
    label: &str,
    errors: &mut Vec<String>,
    mut write: impl FnMut(&mut T, &ExpiredFlowEvent) -> std::io::Result<()>,
    flush: impl FnOnce(&mut T) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let Some(sink) = output else {
        return Ok(());
    };
    let result = events
        .iter()
        .try_for_each(|event| write(sink, event))
        .map_err(|err| ("write", err))
        .and_then(|()| flush(sink).map_err(|err| ("flush", err)));
    if let Err((action, err)) = result {
        errors.push(format!("{label} {action} error: {err}"));
        tracing::warn!(error = %err, "{label} disabled after {action} error");
        *output = None;
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_failures_report_each_output_and_path_once() {
        let dir = std::env::temp_dir();
        let mut sinks = OutputSinks::open(Some(&dir), Some(&dir), Some(&dir));
        let errors = sinks.take_errors();
        assert_eq!(errors.len(), 3);
        for (error, label) in
            errors
                .iter()
                .zip(["alerts jsonl", "expired flows jsonl", "expired flows csv"])
        {
            let prefix = format!("failed to open {label} '{}': ", dir.display());
            assert!(error.starts_with(&prefix), "{error}");
            assert_eq!(error.matches(&prefix).count(), 1, "{error}");
        }
        assert!(sinks.take_errors().is_empty());
    }

    #[test]
    fn failed_alert_is_propagated_recorded_once_and_disables_the_sink() {
        struct BrokenAlert;
        impl Serialize for BrokenAlert {
            fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("broken alert"))
            }
        }

        let path =
            std::env::temp_dir().join(format!("netscope-alert-{}.jsonl", std::process::id()));
        let mut sinks = OutputSinks::open(Some(&path), None, None);
        let err = sinks.write_alert(&BrokenAlert).unwrap_err();
        assert_eq!(err.to_string(), "alert write error: broken alert");
        assert!(sinks.alerts_jsonl.is_none());
        sinks.write_alert(&BrokenAlert).unwrap();
        assert_eq!(
            sinks.take_errors(),
            [format!("alerts jsonl output error: {err}")]
        );
        std::fs::remove_file(path).unwrap();
    }
}
