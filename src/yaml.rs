/*
Author(s): Eliška Červinková <eliska.cervinkova@cesnet.cz>
Copyright: (C) 2026 CESNET, z.s.p.o.
SPDX-License-Identifier: BSD-3-Clause

This file represents a yaml parser.
*/

use crate::argument::{Args, Commands};
use crate::structures::{Analysis, CaptureMode, CreatedLogs, Dir, Mode, Modules};
use byte_unit::{Byte, UnitType};
use is_executable::IsExecutable;
use serde_yaml_ng::{Mapping, Sequence, Value};
use std::fs;
use std::fs::File;
use std::fs::OpenOptions;
use std::io::{BufReader, BufWriter, Write};
use std::path::PathBuf;

use crate::{FLOW_WINDOW, PACKET};
use std::collections::HashSet;
use sysinfo::System;

pub fn open_yaml(file: &PathBuf) -> Result<Value, Box<dyn std::error::Error>> {
    let file = File::open(file)?;
    let reader = BufReader::new(file);
    let text: Value = serde_yaml_ng::from_reader(reader)?;
    Ok(text)
}

pub fn get_root_mapping(suricata_string: &mut Value) -> Result<&mut Mapping, String> {
    suricata_string
        .as_mapping_mut()
        .ok_or_else(|| String::from("Suricata configuration is not a mapping."))
}

pub fn set_mapping_section<'a>(
    parent: &'a mut Mapping,
    name: &str,
    keys: impl IntoIterator<Item = (&'static str, Value)>,
) -> Result<&'a mut Mapping, String> {
    let section = parent
        .entry(Value::String(name.to_string()))
        .or_insert(Value::Mapping(Mapping::new()));

    if section.is_null() {
        *section = Value::Mapping(Mapping::new());
    }
    let section = section
        .as_mapping_mut()
        .ok_or_else(|| format!("The {name} section is not a mapping."))?;

    for (key, value) in keys {
        if !section.contains_key(key) {
            section.insert(Value::String(key.to_string()), value);
        }
    }
    Ok(section)
}

pub fn set_sequence_section<'a>(
    parent: &'a mut Mapping,
    name: &str,
) -> Result<&'a mut Sequence, String> {
    let section = parent
        .entry(Value::String(name.to_string()))
        .or_insert(Value::Sequence(Sequence::new()));

    if section.is_null() {
        *section = Value::Sequence(Sequence::new());
    }
    section
        .as_sequence_mut()
        .ok_or_else(|| format!("The {name} section is not a sequence."))
}

pub fn set_interface_entry(
    interfaces: &mut Sequence,
    interface: &str,
    threads: usize,
    defaults: impl IntoIterator<Item = (&'static str, Value)>,
) -> Result<(), String> {
    let index = match interfaces
        .iter()
        .position(|intf| intf.get("interface").and_then(Value::as_str) == Some(interface))
    {
        Some(index) => index,
        None => {
            let mut new_mapping = Mapping::new();
            new_mapping.insert(
                Value::String("interface".to_string()),
                Value::String(interface.to_string()),
            );
            interfaces.push(Value::Mapping(new_mapping));
            interfaces.len() - 1
        }
    };

    let entry = interfaces[index]
        .as_mapping_mut()
        .ok_or_else(|| format!("The {interface} interface entry is not a mapping."))?;

    entry.insert(
        Value::String("threads".to_string()),
        Value::Number(threads.into()),
    );

    for (key, value) in defaults {
        if let Some(old) = entry.insert(Value::String(key.to_string()), value.clone())
            && old != value
        {
            log::warn!("Interface {interface}: {key} {old:?} overwritten to {value:?}.");
        }
    }
    Ok(())
}

pub fn open_yaml_with_comments(_file: &PathBuf) {
    todo!()
}

pub fn yaml_to_json(yaml: Value) -> serde_json::Value {
    serde_json::to_value(yaml).expect("Unable to transform yaml to json.")
}

pub fn json_to_yaml(json: serde_json::Value) -> Value {
    serde_yaml_ng::to_value(json).expect("Unable to transform json to yaml.")
}

pub fn close_yaml(yaml: &Value, file: &PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let file = File::create(file)?;
    let mut writer = BufWriter::new(file);

    writeln!(writer, "%YAML 1.1")?;
    writeln!(writer, "---")?;

    let yaml_string = serde_yaml_ng::to_string(yaml)?;
    writer.write_all(yaml_string.as_bytes())?;

    Ok(())
}

pub fn emergency_check_memcap(logs: &mut CreatedLogs, max_memory_usage: u64, workers: u64) {
    let mut suricata_file = match open_yaml(&logs.suri_configuration) {
        Ok(suricata_file) => suricata_file,
        Err(e) => {
            panic!("{e}")
        }
    };

    let mut total_used: u64 = 0;

    let defrag_memcap_str = suricata_file
        .get("defrag")
        .and_then(|d| d.get("memcap"))
        .expect("Unable to get defrag_memcap for emergency check.")
        .as_str()
        .expect("Unable to get defrag_memcap as str.");
    total_used += Byte::parse_str(defrag_memcap_str, true)
        .ok()
        .map(|b| b.as_u64())
        .expect("Unable to convert defrag_memcap to Bytes.");

    let stream_memcap_str = suricata_file
        .get("stream")
        .and_then(|s| s.get("memcap"))
        .expect("Unable to get stream_memcap for emergency check.")
        .as_str()
        .expect("Unable to get stream_memcap as str.");
    total_used += Byte::parse_str(stream_memcap_str, true)
        .ok()
        .map(|b| b.as_u64())
        .expect("Unable to convert stream_memcap to Bytes.");

    let reassembly_memcap_str = suricata_file
        .get("stream")
        .and_then(|s| s.get("reassembly"))
        .and_then(|r| r.get("memcap"))
        .expect("Unable to get reassembly_memcap for emergency check.")
        .as_str()
        .expect("Unable to get reassembly_memcap as str.");
    total_used += Byte::parse_str(reassembly_memcap_str, true)
        .ok()
        .map(|b| b.as_u64())
        .expect("Unable to convert reassembly_memcap to Bytes.");

    let ippair_memcap_str = suricata_file
        .get("ippair")
        .and_then(|i| i.get("memcap"))
        .expect("Unable to get ippair_memcap for emergency check.")
        .as_str()
        .expect("Unable to get ippair_memcap as str.");
    total_used += Byte::parse_str(ippair_memcap_str, true)
        .ok()
        .map(|b| b.as_u64())
        .expect("Unable to convert ippair_memcap to Bytes.");

    let host_memcap_str = suricata_file
        .get("host")
        .and_then(|h| h.get("memcap"))
        .expect("Unable to get host_memcap for emergency check.")
        .as_str()
        .expect("Unable to get host_memcap as str.");
    total_used += Byte::parse_str(host_memcap_str, true)
        .ok()
        .map(|b| b.as_u64())
        .expect("Unable to convert host_memcap to Bytes.");

    let max_pending_packets = suricata_file
        .get("max-pending-packets")
        .and_then(|m| m.as_u64())
        .expect("Unable to transform max-pending-packets as u64.");
    total_used += workers * (PACKET as u64) * max_pending_packets;

    let flow_memcap = suricata_file
        .get_mut("flow")
        .and_then(|h| h.get_mut("memcap"))
        .expect("Unable to get flow_memcap for emergency check.");
    let flow_memcap_str = flow_memcap
        .as_str()
        .expect("Unable to get flow_memcap as str.");
    let flow_memcap_bytes = Byte::parse_str(flow_memcap_str, true)
        .ok()
        .map(|b| b.as_u64())
        .expect("Unable to convert flow_memcap to Bytes.");
    total_used += flow_memcap_bytes;

    if total_used >= max_memory_usage {
        panic!(
            "Unable to increase flow_memcap, emergency mode is unavoidable. Consider to increase max_memory_usage in suriconf.yaml."
        );
    } else {
        let free = max_memory_usage - total_used;
        let new_flow_flow_memcap = free + flow_memcap_bytes;
        *flow_memcap = Value::String(
            Byte::from_u64(new_flow_flow_memcap)
                .get_appropriate_unit(UnitType::Binary)
                .to_string(),
        );

        match close_yaml(&suricata_file, &logs.suri_configuration) {
            Err(e) => {
                panic!("{e}")
            }
            Ok(()) => {}
        }
    }

    truncate_file(&logs.stats);
    truncate_file(&logs.flows);
}

pub fn truncate_file(log_file: &PathBuf) {
    OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(log_file)
        .expect("Unable to truncate file.");
}

pub fn enable_stats(stats: &Value) -> Option<bool> {
    let enabled = stats.get("enabled")?.as_str()?;

    if enabled.eq_ignore_ascii_case("no") || enabled.eq_ignore_ascii_case("false") {
        return Some(true);
    } else if !enabled.eq_ignore_ascii_case("yes") && !enabled.eq_ignore_ascii_case("true") {
        return None;
    }
    Some(false)
}

enum EveLogType {
    Flow,
    Stats,
}

fn create_json_for_logging(
    enabled: bool,
    stats: EveLogType,
) -> Result<Value, Box<dyn std::error::Error>> {
    let required;
    match stats {
        EveLogType::Flow => {
            required = format!(
                r#"
                eve-log:
                  enabled: {}
                  append: no
                  filename: stats.json
                  types:
                    - stats:
                        totals: yes
                        threads: yes
                        deltas: no
                        null-values: true
                "#,
                if enabled { "yes" } else { "no" },
            );
        }
        EveLogType::Stats => {
            required = format!(
                r#"
                eve-log:
                  enabled: {}
                  append: no
                  filename: flows.json
                  types:
                    - flow:
                "#,
                if enabled { "yes" } else { "no" },
            );
        }
    }

    let required = serde_yaml_ng::from_str::<Value>(&required)?;
    Ok(required)
}

pub fn disable_logging(suricata_string: &mut Value) -> Result<(), String> {
    let outputs = suricata_string
        .get_mut("logging")
        .and_then(|v| v.get_mut("outputs"))
        .and_then(|v| v.as_sequence_mut())
        .ok_or_else(|| String::from("Unable to find logging outputs in Suricata configuration."))?;

    for o in outputs.iter_mut() {
        if let Some(m) = o.as_mapping_mut() {
            for key in ["file", "syslog"] {
                if let Some(inner) = m.get_mut(key).and_then(|v| v.as_mapping_mut()) {
                    inner.insert(Value::String("enabled".into()), Value::String("no".into()));
                }
            }
        }
    }
    Ok(())
}

pub fn check_enable_stats_log(suricata_string: &mut Value) -> Result<(), String> {
    if let Some(stats) = suricata_string.get_mut("stats") {
        let result = enable_stats(stats);
        if let None = result {
            return Err(String::from("Unable to enable stats."));
        }
        if let Some(true) = result {
            stats["enabled"] = Value::String("true".to_string());
        };

        stats["interval"] = Value::Number(FLOW_WINDOW.into());

        if let Some(outputs) = suricata_string
            .get_mut("outputs")
            .and_then(|v| v.as_sequence_mut())
        {
            for o in outputs.iter_mut() {
                if let Some(m) = o.as_mapping_mut() {
                    for v in m.values_mut() {
                        if let Some(inner) = v.as_mapping_mut() {
                            inner.insert(
                                Value::String("enabled".into()),
                                Value::String("no".into()),
                            );
                        }
                    }
                }
            }

            for (enabled, log_type) in [
                (false, EveLogType::Stats),
                (false, EveLogType::Flow),
                (true, EveLogType::Stats),
                (true, EveLogType::Flow),
            ] {
                match create_json_for_logging(enabled, log_type) {
                    Ok(required) => {
                        if enabled {
                            outputs.push(required);
                        } else {
                            outputs.retain(|item| item != &required);
                        }
                    }
                    Err(e) => return Err(e.to_string()),
                }
            }
        } else {
            return Err(String::from("Unable to enable stats.json."));
        }
    } else {
        return Err(String::from("Unable to parse Suricata configuration file."));
    }
    Ok(())
}

#[derive(Debug, Default)]
pub struct Suriconf {
    pub suri_configuration: PathBuf,
    pub suricata_bin: PathBuf,
    pub ethtool_bin: Option<PathBuf>,
    pub ip_bin: Option<PathBuf>,
    pub dpdk_hugepages_bin: Option<PathBuf>,
    pub dpdk_testpmd_bin: Option<PathBuf>,
    pub dpdk_hugepages_reset: bool,
    pub log_dir: PathBuf,
    pub res_dir: PathBuf,
    pub socket: PathBuf,
    pub preconf_time: u64,
    pub analysis: Analysis,
    pub mode: Mode,
    pub modules: Vec<Modules>,
    pub interface: String,
    pub capture_mode: CaptureMode,
    pub pcap_file: Option<PathBuf>,
    pub max_memory_usage: u64,
    pub max_cpu_usage_vec: Vec<u64>,
    pub tmalloc: bool,
    pub tmalloc_path: Option<PathBuf>,
}

impl Suriconf {
    pub fn find_suricata_executable_file(&self) -> Result<(), String> {
        if self.suricata_bin.is_executable() {
            Ok(())
        } else {
            Err(String::from(
                "Unable to parse path to Suricata or Suricata is not executable.",
            ))
        }
    }

    pub fn find_ethtool_executable_file(&self) -> Result<(), String> {
        if !self.modules.contains(&Modules::CpuAffinity) {
            return Ok(());
        }

        match &self.ethtool_bin {
            Some(path) if path.is_executable() => Ok(()),
            Some(_) => Err(String::from(
                "Unable to parse path to Ethtool or Ethtool is not executable.",
            )),
            None => Err(String::from("The cpu_affinity module needs Ethtool.")),
        }
    }

    pub fn find_ip_executable_file(&self) -> Result<(), String> {
        if !self.modules.contains(&Modules::CpuAffinity)
            || self.capture_mode != CaptureMode::AF_PACKET
        {
            return Ok(());
        }

        match &self.ip_bin {
            Some(path) if path.is_executable() => Ok(()),
            Some(_) => Err(String::from(
                "Unable to parse path to IP or IP is not executable.",
            )),
            None => Err(String::from("The af_packet capture mode needs IP tool.")),
        }
    }

    pub fn find_dpdk_hugepages_executable_file(&self) -> Result<(), String> {
        if !self.modules.contains(&Modules::CpuAffinity) || self.capture_mode != CaptureMode::DPDK {
            return Ok(());
        }

        match &self.dpdk_hugepages_bin {
            Some(path) if path.is_executable() => Ok(()),
            Some(_) => Err(String::from(
                "Unable to parse path to dpdk-hugepages.py or dpdk-hugepages.py is not executable.",
            )),
            None => Err(String::from(
                "The dpdk capture mode needs dpdk-hugepages tool.",
            )),
        }
    }

    pub fn check_dpdk_device(&self) -> Result<(), String> {
        if !self.modules.contains(&Modules::CpuAffinity) || self.capture_mode != CaptureMode::DPDK {
            return Ok(());
        }

        let device = PathBuf::from(format!("/sys/bus/pci/devices/{}", self.interface));
        if !device.exists() {
            return match fs::read_link(format!("/sys/class/net/{}/device", self.interface)) {
                Ok(pci) => Err(format!(
                    "The dpdk capture mode needs the PCI address of the interface, use {} instead of {}.",
                    pci.file_name()
                        .expect("Unable to get PCI address of the interface.")
                        .to_string_lossy(),
                    self.interface
                )),
                Err(_) => Err(format!(
                    "DPDK interface {} is not a PCI address of an existing device.",
                    self.interface
                )),
            };
        }

        let driver = match fs::read_link(device.join("driver")) {
            Ok(driver) => driver
                .file_name()
                .expect("Unable to get driver name of the PCI device.")
                .to_string_lossy()
                .to_string(),
            Err(_) => {
                return Err(format!(
                    "DPDK interface {} is not bound to any driver.",
                    self.interface
                ));
            }
        };

        if driver != "mlx5_core" {
            return Err(format!(
                "DPDK interface {} uses driver {driver}, the dpdk capture mode supports only mlx5_core.",
                self.interface
            ));
        }

        match fs::read_dir(device.join("net")).map(|mut netdevs| netdevs.next()) {
            Ok(Some(_)) => Ok(()),
            _ => Err(format!(
                "DPDK interface {} has no kernel network interface (netdev), the dpdk capture mode needs it for ethtool.",
                self.interface
            )),
        }
    }

    pub fn find_dpdk_testpmd_executable_file(&self) -> Result<(), String> {
        if !self.modules.contains(&Modules::CpuAffinity) || self.capture_mode != CaptureMode::DPDK {
            return Ok(());
        }

        match &self.dpdk_testpmd_bin {
            Some(path) if path.is_executable() => Ok(()),
            Some(_) => Err(String::from(
                "Unable to parse path to dpdk-testpmd or dpdk-testpmd is not executable.",
            )),
            None => Err(String::from(
                "The dpdk capture mode needs dpdk-testpmd tool.",
            )),
        }
    }

    pub fn find_tmalloc_file(&self) -> Result<(), String> {
        if !self.tmalloc {
            return Ok(());
        }

        match &self.tmalloc_path {
            Some(path) if path.is_file() => Ok(()),
            Some(_) => Err(String::from("Unable to find the tmalloc library.")),
            None => Err(String::from(
                "Enabled tmalloc needs the path to the tmalloc library.",
            )),
        }
    }

    pub fn check_available_memory(&self) -> Result<(), String> {
        let mut sys = System::new();
        sys.refresh_memory();
        let available = sys.available_memory();

        if self.max_memory_usage > available {
            return Err(format!(
                "max_memory_usage {} is more than the available memory {}.",
                Byte::from_u64(self.max_memory_usage).get_appropriate_unit(UnitType::Binary),
                Byte::from_u64(available).get_appropriate_unit(UnitType::Binary)
            ));
        }

        Ok(())
    }

    pub fn check_read_write_for_dir(&self, dir: Dir) -> Result<(), String> {
        let (path, name) = match dir {
            Dir::LogDir => (&self.log_dir, "log"),
            Dir::ResDir => (&self.res_dir, "configuration results"),
        };

        if fs::read_dir(path).is_err() {
            return Err(format!("Unable to read {name} directory."));
        }

        fs::read_dir(path).map_err(|e| format!("Unable to read {name} directory: {e}."))?;
        tempfile::tempfile_in(path)
            .map_err(|e| format!("Unable to write to {name} directory: {e}."))?;
        Ok(())
    }

    pub fn init_suriconf_structure() -> Self {
        Self::default()
    }
    pub fn create_suriconf_structure(&mut self, args: &Args, suriconf_string: &Value) {
        self.suri_configuration = match &args.suricata_config {
            Some(cfg) => cfg.clone(),
            None => self
                .find_suri_configuration(suriconf_string)
                .expect("Unable to find suri-configuration."),
        };

        self.mode = match &args.mode {
            Some(mode) => mode.clone(),
            None => self
                .find_mode(suriconf_string)
                .expect("Unable to decide Suriconf mode."),
        };

        self.modules = match &args.modules {
            Some(modules) => modules.clone(),
            None => self
                .find_modules(suriconf_string)
                .expect("Unable to parse modules."),
        };

        self.tmalloc = match args.tmalloc {
            Some(tmalloc) => tmalloc,
            None => self
                .find_tmalloc(suriconf_string)
                .expect("Unable to parse tmalloc."),
        };

        self.tmalloc_path = match &args.tmalloc_path {
            Some(path) => Some(path.clone()),
            None => self.find_tmalloc_path(suriconf_string),
        };

        self.suricata_bin = if let Some(Commands::Suricata {
            path_to_bin: Some(p),
            ..
        }) = &args.cmd
        {
            p.clone()
        } else {
            self.find_suricata_bin(suriconf_string)
                .expect("Unable to parse path to Suricata binary file.")
        };

        self.ethtool_bin = if let Some(Commands::Suricata {
            ethtool_bin: Some(p),
            ..
        }) = &args.cmd
        {
            Some(p.clone())
        } else {
            self.find_ethtool_bin(suriconf_string)
        };

        self.ip_bin = if let Some(Commands::Suricata {
            ip_bin: Some(p), ..
        }) = &args.cmd
        {
            Some(p.clone())
        } else {
            self.find_ip_bin(suriconf_string)
        };

        self.dpdk_hugepages_bin = if let Some(Commands::Suricata {
            dpdk_hugepages_bin: Some(p),
            ..
        }) = &args.cmd
        {
            Some(p.clone())
        } else {
            self.find_dpdk_hugepages_bin(suriconf_string)
        };

        self.dpdk_testpmd_bin = if let Some(Commands::Suricata {
            dpdk_testpmd_bin: Some(p),
            ..
        }) = &args.cmd
        {
            Some(p.clone())
        } else {
            self.find_dpdk_testpmd_bin(suriconf_string)
        };

        self.dpdk_hugepages_reset = if let Some(Commands::Suricata {
            dpdk_hugepages_reset: true,
            ..
        }) = &args.cmd
        {
            true
        } else {
            false
        };

        self.log_dir = if let Some(Commands::Suricata {
            path_to_logs: Some(p),
            ..
        }) = &args.cmd
        {
            p.clone()
        } else {
            self.find_log_dir(suriconf_string)
                .expect("Unable to parse path to logs.")
        };

        self.res_dir = if let Some(p) = &args.path_to_results {
            p.clone()
        } else {
            self.find_res_dir(suriconf_string)
                .expect("Unable to parse path to configuration results.")
        };

        self.socket = if let Some(Commands::Suricata {
            path_to_socket: Some(p),
            ..
        }) = &args.cmd
        {
            p.clone()
        } else {
            self.find_socket(suriconf_string)
                .expect("Unable to parse path to unix socket.")
        };

        self.preconf_time = if let Some(Commands::Suricata {
            preconf_time: Some(p),
            ..
        }) = &args.cmd
        {
            p.clone()
        } else {
            self.find_preconf_time(suriconf_string)
                .expect("Unable to parse time for preconfiguration.")
        };

        self.interface = if let Some(Commands::Var {
            interface: Some(interface),
            ..
        }) = &args.cmd
        {
            interface.clone()
        } else {
            self.find_interface(suriconf_string)
                .expect("Unable to parse interface.")
        };

        self.capture_mode = if let Some(Commands::Var {
            capture_mode: Some(capture_mode),
            ..
        }) = &args.cmd
        {
            capture_mode.clone()
        } else {
            self.find_capture_mode(suriconf_string)
                .expect("Unable to parse capture mode")
        };

        self.pcap_file = if let Some(Commands::Var {
            pcap_file: Some(pcap_file),
            ..
        }) = &args.cmd
        {
            Some(pcap_file.clone())
        } else {
            self.find_pcap_file(suriconf_string)
        };

        self.max_memory_usage = if let Some(Commands::Var {
            max_memory_usage: Some(max_memory_usage),
            ..
        }) = &args.cmd
        {
            *max_memory_usage
        } else {
            self.find_max_memory_usage(suriconf_string)
                .expect("Unable to parse max memory usage.")
        };

        let result = if let Some(Commands::Var {
            max_cpu_usage_vec: Some(max_cpu_usage_vec),
            ..
        }) = &args.cmd
        {
            parse_cpu_list(&max_cpu_usage_vec)
        } else {
            self.find_max_cpu_usage_vec(suriconf_string)
        };

        self.max_cpu_usage_vec = match result {
            Ok(cpus) => cpus,
            // The pcap capture mode does not use cpus.
            Err(msg) if self.capture_mode == CaptureMode::PCAP => {
                log::warn!("Ignoring max_cpu_usage_vec in the pcap capture mode: {msg}");
                Vec::new()
            }
            Err(msg) => panic!("Unable to parse max cpu usage vector: {msg}"),
        };
    }
    pub fn find_suri_configuration(&self, text: &Value) -> Option<PathBuf> {
        text.get("suri-configuration")
            .and_then(|c| c.as_str())
            .map(|s| PathBuf::from(s))
    }

    pub fn find_mode(&self, text: &Value) -> Option<Mode> {
        let modify = text
            .get("mode")
            .and_then(|m| m.get("modify"))
            .and_then(|e| e.get("enabled"))?
            .as_bool()?;

        let suggestion = text
            .get("mode")
            .and_then(|m| m.get("suggestion"))
            .and_then(|e| e.get("enabled"))?
            .as_bool()?;

        if (modify && suggestion) || (!modify && !suggestion) {
            None
        } else if modify {
            let modify = text
                .get("mode")
                .and_then(|m| m.get("modify"))
                .and_then(|m| m.get("yaml_change"))?
                .as_str()?;
            let mode = match modify {
                "ask" => Some(Mode::AskModify),
                "force" => Some(Mode::ForceModify),
                _ => None,
            };
            mode
        } else {
            Some(Mode::Suggestion)
        }
    }

    pub fn find_modules(&self, text: &Value) -> Option<Vec<Modules>> {
        let mut vec_modules: Vec<Modules> = Vec::new();

        match text.get("modules").and_then(|v| v.as_sequence()) {
            Some(modules) => {
                for module in modules {
                    let enabled = module
                        .get("enabled")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);

                    if enabled {
                        let module_str = module.get("name").and_then(|v| v.as_str())?;
                        vec_modules.push(Modules::new(module_str));
                    }
                }
                Some(vec_modules)
            }
            None => None,
        }
    }
    pub fn find_suricata_bin(&self, text: &Value) -> Option<PathBuf> {
        text.get("suricata-bin")
            .and_then(|c| c.as_str())
            .map(|c| PathBuf::from(c))
    }

    pub fn find_ethtool_bin(&self, text: &Value) -> Option<PathBuf> {
        text.get("ethtool-bin")
            .and_then(|c| c.as_str())
            .map(|c| PathBuf::from(c))
    }

    pub fn find_ip_bin(&self, text: &Value) -> Option<PathBuf> {
        text.get("ip-bin")
            .and_then(|c| c.as_str())
            .map(|c| PathBuf::from(c))
    }

    pub fn find_dpdk_hugepages_bin(&self, text: &Value) -> Option<PathBuf> {
        text.get("dpdk-hugepages-bin")
            .and_then(|c| c.as_str())
            .map(|c| PathBuf::from(c))
    }

    pub fn find_dpdk_testpmd_bin(&self, text: &Value) -> Option<PathBuf> {
        text.get("dpdk-testpmd-bin")
            .and_then(|c| c.as_str())
            .map(|c| PathBuf::from(c))
    }

    pub fn find_log_dir(&self, text: &Value) -> Option<PathBuf> {
        text.get("log-dir")
            .and_then(|c| c.as_str())
            .map(|c| PathBuf::from(c))
    }

    pub fn find_res_dir(&self, text: &Value) -> Option<PathBuf> {
        text.get("res-dir")
            .and_then(|c| c.as_str())
            .map(|c| PathBuf::from(c))
    }

    pub fn find_socket(&self, text: &Value) -> Option<PathBuf> {
        text.get("socket")
            .and_then(|c| c.as_str())
            .map(|c| PathBuf::from(c))
    }

    pub fn find_preconf_time(&self, text: &Value) -> Option<u64> {
        text.get("preconf-time").and_then(|t| t.as_u64())
    }

    pub fn find_tmalloc(&self, text: &Value) -> Option<bool> {
        text.get("tmalloc")
            .and_then(|t| t.get("enabled"))
            .and_then(|e| e.as_bool())
    }

    pub fn find_tmalloc_path(&self, text: &Value) -> Option<PathBuf> {
        text.get("tmalloc")
            .and_then(|t| t.get("path"))
            .and_then(|p| p.as_str())
            .map(|p| PathBuf::from(p))
    }

    pub fn find_analysis(&self, text: &Value) -> Option<Analysis> {
        text.get("analysis")
            .and_then(|a| a.as_str())
            .and_then(|a| match a {
                "static" => Some(Analysis::Static),
                "dynamic" => Some(Analysis::Dynamic),
                _ => None,
            })
    }

    pub fn find_interface(&self, text: &Value) -> Option<String> {
        text.get("variables")
            .and_then(|c| c.get("interface"))
            .and_then(|c| c.as_str())
            .map(|s| s.to_string())
    }

    pub fn find_capture_mode(&self, text: &Value) -> Option<CaptureMode> {
        text.get("variables")
            .and_then(|c| c.get("capture_mode"))
            .and_then(|c| c.as_str())
            .and_then(|a| match a {
                "dpdk" => Some(CaptureMode::DPDK),
                "af_packet" => Some(CaptureMode::AF_PACKET),
                "pcap" => Some(CaptureMode::PCAP),
                _ => None,
            })
    }

    pub fn find_pcap_file(&self, text: &Value) -> Option<PathBuf> {
        text.get("variables")
            .and_then(|c| c.get("pcap_file"))
            .and_then(|c| c.as_str())
            .map(PathBuf::from)
    }

    pub fn check_capture_mode(&self) -> Result<(), String> {
        if self.capture_mode != CaptureMode::PCAP {
            return Ok(());
        }

        if self
            .modules
            .iter()
            .any(|m| matches!(m, Modules::FlowThreads | Modules::CpuAffinity))
        {
            return Err(String::from(
                "The pcap capture mode supports only the flow and memory_usage modules, \
                disable flow_threads and cpu_affinity.",
            ));
        }

        match &self.pcap_file {
            Some(pcap) if pcap.exists() => Ok(()),
            Some(pcap) => Err(format!("The pcap {} does not exist.", pcap.display())),
            None => Err(String::from("The pcap capture mode needs pcap_file.")),
        }
    }

    pub fn find_max_memory_usage(&self, text: &Value) -> Option<u64> {
        let max_memory_usage = text
            .get("variables")
            .and_then(|c| c.get("max_memory_usage"))
            .and_then(|c| c.as_str())?;

        let byte: Option<u64> = Byte::parse_str(max_memory_usage, true)
            .ok()
            .map(|b| b.as_u64());
        byte
    }

    pub fn find_max_cpu_usage_vec(&self, text: &Value) -> Result<Vec<u64>, String> {
        let seq = text
            .get("variables")
            .and_then(|c| c.get("max_cpu_usage_vec"))
            .and_then(|v| v.as_sequence())
            .ok_or_else(|| "Missing 'max_cpu_usage_vec' in Suriconf configuration".to_string())?;

        let mut cpus: Vec<u64> = Vec::new();
        let mut seen = HashSet::new();

        for item in seq {
            let s = match item {
                Value::Number(n) => n.to_string(),
                Value::String(s) => s.clone(),
                u => return Err(format!("Invalid CPU {:?}.", u)),
            };

            insert_cpu(&s, &mut seen, &mut cpus)?;
        }
        Ok(cpus)
    }
}

pub fn fix_interface_cpu_set(suricata_string: &mut Value) {
    let interface_spec_cpu_sets = suricata_string
        .get_mut("threading")
        .expect("Unable to get threading.")
        .get_mut("cpu-affinity")
        .expect("Unable to get cpu-affinity.")
        .get_mut("worker-cpu-set")
        .expect("Unable to get worker-cpu-set.")
        .get_mut("interface-specific-cpu-set")
        .expect("")
        .as_sequence_mut()
        .expect("Unable to get interface-specific-cpu-set.");

    for item in interface_spec_cpu_sets {
        if let Value::Mapping(map) = item {
            let interface = map.remove(&Value::String("interface".into()));
            let cpu = map.remove(&Value::String("cpu".into()));
            let mode = map.remove(&Value::String("mode".into()));
            let prio = map.remove(&Value::String("prio".into()));

            let mut new_map = Mapping::new();

            if let Some(v) = interface {
                new_map.insert(Value::String("interface".into()), v);
            }
            if let Some(v) = cpu {
                new_map.insert(Value::String("cpu".into()), v);
            }
            if let Some(v) = mode {
                new_map.insert(Value::String("mode".into()), v);
            }
            if let Some(v) = prio {
                new_map.insert(Value::String("prio".into()), v);
            }

            *map = new_map;
        }
    }
}

fn parse_cpu_list(items: &[String]) -> Result<Vec<u64>, String> {
    let mut cpus = Vec::new();
    let mut seen = HashSet::new();
    for item in items {
        insert_cpu(item, &mut seen, &mut cpus)?;
    }
    Ok(cpus)
}

pub fn expand_cpu_range(s: &str) -> Result<Vec<u64>, String> {
    let s = s.trim();
    if s == "all" {
        return online_cpus();
    }

    let (start, end) = parse_cpu_range(s)?;
    if (end as usize) < num_cpus::get() {
        Ok((start..=end).collect())
    } else {
        Err(format!("CPU {} is not available.", end))
    }
}

fn online_cpus() -> Result<Vec<u64>, String> {
    let online = fs::read_to_string("/sys/devices/system/cpu/online")
        .map_err(|e| format!("Unable to read online CPUs: {e}."))?;

    let mut cpus = Vec::new();
    for item in online.trim().split(',') {
        let (start, end) = parse_cpu_range(item)?;
        cpus.extend(start..=end);
    }
    Ok(cpus)
}

fn parse_cpu_range(s: &str) -> Result<(u64, u64), String> {
    let parse = |cpu: &str| {
        cpu.trim()
            .parse::<u64>()
            .map_err(|_| format!("Invalid CPU {}.", cpu))
    };

    let (start, end) = match s.split_once('-') {
        Some((start, end)) => (parse(start)?, parse(end)?),
        None => {
            let cpu = parse(s)?;
            (cpu, cpu)
        }
    };

    if start <= end {
        Ok((start, end))
    } else {
        Err(format!(
            "Invalid CPU range '{}-{}', start must not be greater than end.",
            start, end
        ))
    }
}

pub fn insert_cpu(s: &str, seen: &mut HashSet<u64>, cpus: &mut Vec<u64>) -> Result<(), String> {
    for cpu in expand_cpu_range(s)? {
        if seen.insert(cpu) {
            cpus.push(cpu);
        }
    }
    Ok(())
}
