use crate::{capture_source::CaptureSource, output_paths};
use netscope::config;
use std::collections::{BTreeSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

const SAVEFILE_FLUSH_INTERVAL_PACKETS: u64 = 1024;
const SAVEFILE_GLOBAL_HEADER_BYTES: u64 = 24;
const SAVEFILE_PACKET_RECORD_BYTES: u64 = 16;

#[derive(Debug, Clone, Copy)]
struct PcapRotationPolicy {
    max_bytes: u64,
    max_files: usize,
}

impl PcapRotationPolicy {
    fn from_output(output: &config::OutputConfig) -> Option<Self> {
        if output.write_pcap_rotate_mb == 0 && output.write_pcap_max_files == 0 {
            return None;
        }
        Some(PcapRotationPolicy {
            max_bytes: output.write_pcap_rotate_mb.saturating_mul(1024 * 1024),
            max_files: output.write_pcap_max_files,
        })
    }
}

pub(crate) struct RotatingSavefile {
    base_path: PathBuf,
    rotation: Option<PcapRotationPolicy>,
    current_segment: u64,
    current_bytes: u64,
    segment_paths: VecDeque<PathBuf>,
    savefile: Option<pcap::Savefile>,
}

impl RotatingSavefile {
    pub(crate) fn open(
        cap: &mut CaptureSource,
        output: &config::OutputConfig,
    ) -> Result<Option<Self>, pcap::Error> {
        let Some(base_path) = output.write_pcap.as_deref() else {
            return Ok(None);
        };
        let rotation = PcapRotationPolicy::from_output(output);
        let (current_segment, segment_paths, savefile) = if rotation.is_some() {
            let existing = Self::collect_existing_segments(base_path)
                .map_err(|err| pcap::Error::PcapError(err.to_string()))?;
            (
                existing.last().map_or(0, |(index, _)| *index),
                existing.into_iter().map(|(_, path)| path).collect(),
                None,
            )
        } else {
            (0, VecDeque::new(), Some(cap.savefile(base_path, false)?))
        };
        Ok(Some(Self {
            base_path: base_path.to_owned(),
            rotation,
            current_segment,
            current_bytes: 0,
            segment_paths,
            savefile,
        }))
    }

    pub(crate) fn needs_segment(&self) -> bool {
        self.rotation
            .is_some_and(|policy| self.savefile.is_none() || self.current_bytes >= policy.max_bytes)
    }

    pub(crate) fn has_open_segment(&self) -> bool {
        self.savefile.is_some()
    }

    fn write_packet(
        &mut self,
        packet: &pcap::Packet<'_>,
        packet_count: u64,
    ) -> Result<(), pcap::Error> {
        let savefile = self.savefile.as_mut().expect("segment opened before write");
        savefile.write(packet);
        let first_in_segment = self.current_bytes == SAVEFILE_GLOBAL_HEADER_BYTES;
        if first_in_segment || packet_count.is_multiple_of(SAVEFILE_FLUSH_INTERVAL_PACKETS) {
            savefile.flush()?;
        }

        if let Some(rotation) = self.rotation {
            if first_in_segment {
                self.prune_old_segments(rotation.max_files);
            }
            self.current_bytes = self.current_bytes.saturating_add(
                SAVEFILE_PACKET_RECORD_BYTES.saturating_add(packet.data.len() as u64),
            );
        }

        Ok(())
    }

    pub(crate) fn open_next_segment(&mut self, cap: &mut CaptureSource) -> Result<(), pcap::Error> {
        self.flush()?;
        let index = self
            .current_segment
            .checked_add(1)
            .ok_or_else(|| pcap::Error::PcapError("PCAP segment index exhausted".into()))?;
        let path = Self::segment_path(&self.base_path, index);
        self.savefile = Some(cap.savefile(&path, true)?);
        self.segment_paths.push_back(path);
        self.current_segment = index;
        self.current_bytes = SAVEFILE_GLOBAL_HEADER_BYTES;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), pcap::Error> {
        if let Some(file) = &mut self.savefile {
            file.flush()?;
        }
        Ok(())
    }

    fn segment_path(base_path: &Path, segment: u64) -> PathBuf {
        let parent = base_path.parent().unwrap_or_else(|| Path::new(""));
        let stem = base_path
            .file_stem()
            .or_else(|| base_path.file_name())
            .unwrap_or_else(|| OsStr::new("capture"));

        let mut filename = OsString::from(stem);
        filename.push(format!(".{:06}", segment));
        if let Some(ext) = base_path.extension() {
            filename.push(".");
            filename.push(ext);
        }

        parent.join(filename)
    }

    fn collect_existing_segments(base_path: &Path) -> std::io::Result<Vec<(u64, PathBuf)>> {
        let parent = base_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut indices = BTreeSet::new();
        for entry in std::fs::read_dir(parent)? {
            if let Some(index) = Self::segment_number(base_path, &entry?.path()) {
                indices.insert(index);
            }
        }
        // Look up the name rotation would actually open. The filesystem resolves
        // case aliases, and retention can never prune a differently named file.
        let mut segments = Vec::new();
        for index in indices {
            let path = Self::segment_path(base_path, index);
            let kind = match path.symlink_metadata() {
                Ok(metadata) => metadata.file_type(),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            };
            if kind.is_file() || kind.is_symlink() {
                segments.push((index, path));
            }
        }
        Ok(segments)
    }

    fn segment_number(base_path: &Path, path: &Path) -> Option<u64> {
        let numbered = if base_path.extension().is_some() {
            Path::new(path.file_stem()?)
        } else {
            path
        };
        let index: u64 = numbered.extension()?.to_str()?.parse().ok()?;
        (index != 0).then_some(index)
    }

    fn is_segment_name(base_path: &Path, path: &Path) -> bool {
        let Some(index) = Self::segment_number(base_path, path) else {
            return false;
        };
        let expected = Self::segment_path(base_path, index);
        let (Some(expected), Some(actual)) = (expected.file_name(), path.file_name()) else {
            return false;
        };
        if cfg!(any(target_os = "macos", windows)) {
            expected.eq_ignore_ascii_case(actual)
        } else {
            expected == actual
        }
    }

    fn prune_old_segments(&mut self, max_files: usize) {
        while self.segment_paths.len() > max_files {
            if let Some(old_path) = self.segment_paths.pop_front()
                && let Err(err) = std::fs::remove_file(&old_path)
            {
                tracing::warn!(
                    path = %old_path.display(),
                    error = %err,
                    "failed to remove old rotated pcap file"
                );
            }
        }
    }
}

pub(crate) fn write_packet_to_savefile(
    savefile: &mut Option<&mut RotatingSavefile>,
    packet: &pcap::Packet<'_>,
    packet_count: u64,
) -> Result<(), pcap::Error> {
    if let Some(file) = savefile.as_mut() {
        file.write_packet(packet, packet_count)?;
    }
    Ok(())
}

pub(crate) fn flush_savefile(
    savefile: &mut Option<&mut RotatingSavefile>,
) -> Result<(), pcap::Error> {
    if let Some(file) = savefile.as_mut() {
        file.flush()?;
    }
    Ok(())
}

pub(crate) fn validate_segment_paths(
    base: &Path,
    reads: &[(&str, &Path)],
    outputs: &[(&str, &Path)],
) -> Result<(), String> {
    let segments = RotatingSavefile::collect_existing_segments(base).map_err(|err| {
        format!(
            "cannot enumerate rotated segments for {}: {err}",
            base.display()
        )
    })?;
    let next_index = segments
        .last()
        .map_or(1, |(index, _)| index.saturating_add(1));
    let next_path = RotatingSavefile::segment_path(base, next_index);
    for (name, path) in reads.iter().chain(
        outputs
            .iter()
            .filter(|(name, _)| *name != "output.write_pcap"),
    ) {
        let resolved = output_paths::resolved(path)?;
        let in_namespace = |candidate: &Path| -> Result<bool, String> {
            Ok(output_paths::same_parent(base, candidate)?
                && RotatingSavefile::is_segment_name(base, candidate))
        };
        if in_namespace(path)? || in_namespace(&resolved)? {
            return Err(format!(
                "{name} overlaps the rotated PCAP filename namespace"
            ));
        }
        output_paths::validate(
            &[(*name, *path)],
            &[("next rotated PCAP segment", next_path.as_path())],
        )?;
        for (_, segment) in &segments {
            output_paths::validate(
                &[(*name, *path)],
                &[("rotated PCAP segment", segment.as_path())],
            )?;
        }
    }
    Ok(())
}
