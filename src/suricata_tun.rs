/*
Author(s): Eliška Červinková <eliska.cervinkova@cesnet.cz>
Copyright: (C) 2026 CESNET, z.s.p.o.
SPDX-License-Identifier: BSD-3-Clause

This file represents a Suricata configuration tuning performed before Suricata is in preconfiguration run.
*/

use crate::structures::{CaptureMode, JsonVar, Keys, Modules};
use crate::yaml::{
    Suriconf, get_root_mapping, set_interface_entry, set_mapping_section, set_sequence_section,
};
use crate::{MANAGER_START, MTU, RECYCLER_START};
use chrono::{DateTime, Utc};
use procfs::{Current, Meminfo};
use serde_yaml_ng::{Mapping, Sequence, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

#[derive(PartialEq, Eq, Default)]
enum Interface {
    Specific,
    #[default]
    Default,
}

pub fn check_set_cpu_affinity(
    suricata_string: &mut Value,
    suriconf: &Suriconf,
    json_var: &mut JsonVar,
    datetime: &DateTime<Utc>,
) -> Result<(), String> {
    let mgmt_cores = (RECYCLER_START + MANAGER_START) as usize;
    let available = suriconf.max_cpu_usage_vec.len();
    let flow_threads = suriconf.modules.contains(&Modules::FlowThreads);
    let cpu_affinity = suriconf.modules.contains(&Modules::CpuAffinity);
    let memory_module = suriconf.modules.contains(&Modules::MemoryModule);

    let required = match (flow_threads, cpu_affinity) {
        (true, true) => mgmt_cores + 1, // at least one core for worker
        (true, false) => mgmt_cores,
        (false, true) => 1,
        (false, false) => 0,
    };

    if available < required {
        return Err(format!(
            "The max_cpu_usage_vec has {available} core(s), but the enabled modules need at least {required}."
        ));
    }

    let mut interface_spec = Interface::default();

    if memory_module {
        set_ippair_section(suricata_string)?;
        set_host_section(suricata_string)?;
        set_packet_section(suricata_string)?;
        set_stream_reassembly_section(suricata_string)?;
    }

    if flow_threads && cpu_affinity {
        set_flow_management_section(suricata_string)?;
        interface_spec = Interface::Specific;
        set_threading_section(suricata_string)?;
        set_runmode_section(suricata_string)?;
        set_management_section(suricata_string)?;
        set_worker_section(suricata_string)?;

        set_management_set(suricata_string, suriconf)?;
        let mut edited_max_cpu_usage_vec = suriconf
            .max_cpu_usage_vec
            .get((RECYCLER_START + MANAGER_START) as usize..)
            .map(|v| v.to_vec())
            .ok_or("Unable to parse cpu_set vector.")?;
        set_interface_specific_section(
            suricata_string,
            suriconf,
            &mut edited_max_cpu_usage_vec,
            datetime,
        )?;
    } else if cpu_affinity {
        // max_cpu_usage_vec is just for worker threads
        interface_spec = Interface::Specific;
        set_threading_section(suricata_string)?;
        set_runmode_section(suricata_string)?;
        set_worker_section(suricata_string)?;
        set_interface_specific_section(
            suricata_string,
            suriconf,
            &mut suriconf.max_cpu_usage_vec.clone(),
            datetime,
        )?;
    } else if flow_threads {
        // max_cpu_usage_vec is just for management threads
        set_flow_management_section(suricata_string)?;
        set_threading_section(suricata_string)?;
        set_management_section(suricata_string)?;
        set_management_set(suricata_string, suriconf)?;
    }

    if interface_spec == Interface::Specific {
        let worker_interface_index = get_interface_specific_cpu_set(suricata_string)?
            .iter()
            .position(|v| v["interface"] == suriconf.interface.as_str())
            .ok_or("Unable to find interface.")?;

        json_var.var_index.insert(
            Keys::wrk_cpu_set,
            serde_json::Value::String(worker_interface_index.to_string()),
        );

        let af_packet_interface_index = get_af_packet(suricata_string)
            .ok()
            .and_then(|interfaces| {
                interfaces
                    .iter()
                    .position(|v| v["interface"] == suriconf.interface.as_str())
            })
            .map_or("None".to_string(), |index| index.to_string());

        json_var.var_index.insert(
            Keys::af_packet_interface_threads,
            serde_json::Value::String(af_packet_interface_index),
        );

        let dpdk_interface_index = get_dpdk(suricata_string)
            .ok()
            .and_then(|interfaces| {
                interfaces
                    .iter()
                    .position(|v| v["interface"] == suriconf.interface.as_str())
            })
            .map_or("None".to_string(), |index| index.to_string());

        json_var.var_index.insert(
            Keys::dpdk_interface_threads,
            serde_json::Value::String(dpdk_interface_index.clone()),
        );
        json_var.var_index.insert(
            Keys::dpdk_interface_mtu,
            serde_json::Value::String(dpdk_interface_index),
        );
    } else {
        json_var.var_index.insert(
            Keys::wrk_cpu_set,
            serde_json::Value::String("None".to_string()),
        );
    }
    Ok(())
}

fn set_packet_section(suricata_string: &mut Value) -> Result<(), String> {
    let root = get_root_mapping(suricata_string)?;

    if !root.contains_key("max-pending-packets") {
        root.insert(
            Value::String("max-pending-packets".to_string()),
            Value::Number(10000u64.into()), // TODO testing from 10000 to 65000
        );
    }

    if !root.contains_key("default-packet-size") {
        root.insert(
            Value::String("default-packet-size".to_string()),
            Value::Number(1514u64.into()),
        );
    }
    Ok(())
}

fn set_ippair_section(suricata_string: &mut Value) -> Result<(), String> {
    let root = get_root_mapping(suricata_string)?;
    set_mapping_section(
        root,
        "ippair",
        [
            ("hash-size", Value::Number(4096u64.into())),
            ("prealloc", Value::Number(1000u64.into())),
            ("memcap", Value::String("32 MiB".to_string())),
        ],
    )?;
    Ok(())
}

fn set_host_section(suricata_string: &mut Value) -> Result<(), String> {
    let root = get_root_mapping(suricata_string)?;
    set_mapping_section(
        root,
        "host",
        [
            ("hash-size", Value::Number(4096u64.into())),
            ("prealloc", Value::Number(1000u64.into())),
            ("memcap", Value::String("32 MiB".to_string())),
        ],
    )?;
    Ok(())
}

fn set_stream_reassembly_section(suricata_string: &mut Value) -> Result<(), String> {
    let root = get_root_mapping(suricata_string)?;
    let stream = set_mapping_section(
        root,
        "stream",
        [
            ("memcap", Value::String("64 MiB".to_string())),
            ("prealloc-sessions", Value::Number(2048u64.into())),
        ],
    )?;
    set_mapping_section(
        stream,
        "reassembly",
        [
            ("memcap", Value::String("256 MiB".to_string())),
            ("segment-prealloc", Value::Number(2048u64.into())),
        ],
    )?;
    Ok(())
}

fn set_flow_management_section(suricata_string: &mut Value) -> Result<(), String> {
    let root = get_root_mapping(suricata_string)?;

    set_mapping_section(
        root,
        "flow",
        [
            ("managers", Value::Number(1u64.into())),
            ("recyclers", Value::Number(1u64.into())),
        ],
    )?;
    Ok(())
}

pub fn set_threading_section(suricata_string: &mut Value) -> Result<(), String> {
    match suricata_string.get_mut("threading") {
        Some(threading) => {
            let threading = threading
                .as_mapping_mut()
                .ok_or("Threading section is not a mapping.")?;
            match threading.get_mut("set-cpu-affinity") {
                Some(set_cpu_affinity) => {
                    if *set_cpu_affinity == "no" {
                        *set_cpu_affinity = Value::String("yes".to_string());
                    }
                }
                None => {
                    threading.insert(
                        Value::String("set-cpu-affinity".to_string()),
                        Value::String("yes".to_string()),
                    );
                }
            }
        }
        None => {
            let mut threading = Mapping::new();
            threading.insert(
                Value::String("set-cpu-affinity".to_string()),
                Value::String("yes".to_string()),
            );

            suricata_string
                .as_mapping_mut()
                .ok_or("Suricata configuration is not a mapping.")?
                .insert(
                    Value::String("threading".to_string()),
                    Value::Mapping(threading),
                );
        }
    }
    Ok(())
}

pub fn set_runmode_section(suricata_string: &mut Value) -> Result<(), String> {
    match suricata_string.get_mut("runmode") {
        Some(runmode) => {
            if *runmode != "workers" {
                *runmode = Value::String("workers".to_string());
            }
        }
        None => {
            suricata_string
                .as_mapping_mut()
                .ok_or("Suricata configuration is not a mapping.")?
                .insert(
                    Value::String("runmode".to_string()),
                    Value::String("workers".to_string()),
                );
        }
    }
    Ok(())
}

pub fn set_worker_section(suricata_string: &mut Value) -> Result<(), String> {
    let cpu_affinity = get_cpu_affinity(suricata_string)?;
    if cpu_affinity.get("worker-cpu-set").is_none() {
        cpu_affinity
            .as_mapping_mut()
            .ok_or("Cpu-affinity section is not a mapping.")?
            .insert(
                Value::String("worker-cpu-set".to_string()),
                Value::Mapping(Mapping::new()),
            );
    }
    Ok(())
}

pub fn set_management_section(suricata_string: &mut Value) -> Result<(), String> {
    let cpu_affinity = get_cpu_affinity(suricata_string)?
        .as_mapping_mut()
        .ok_or("Cpu-affinity section is not a mapping.")?;

    match cpu_affinity.get_mut("management-cpu-set") {
        Some(management_cpu_set) => {
            let management_cpu_set = management_cpu_set
                .as_mapping_mut()
                .ok_or("Management-cpu-set is not a mapping.")?;
            if management_cpu_set.get("cpu").is_none() {
                management_cpu_set.insert(
                    Value::String("cpu".to_string()),
                    Value::Sequence(Sequence::new()),
                );
            }
        }
        None => {
            let mut management_cpu_set = Mapping::new();
            management_cpu_set.insert(
                Value::String("cpu".to_string()),
                Value::Sequence(Sequence::new()),
            );
            cpu_affinity.insert(
                Value::String("management-cpu-set".to_string()),
                Value::Mapping(management_cpu_set),
            );
        }
    }
    Ok(())
}

pub fn get_cpu_affinity(suricata_string: &mut Value) -> Result<&mut Value, String> {
    let threading = suricata_string
        .get_mut("threading")
        .ok_or("Unable to get threading section.")?
        .as_mapping_mut()
        .ok_or("Threading section is not a mapping.")?;

    if !threading.contains_key("cpu-affinity") {
        threading.insert(
            Value::String("cpu-affinity".to_string()),
            Value::Mapping(Mapping::new()),
        );
    }

    threading
        .get_mut("cpu-affinity")
        .ok_or("Unable to get cpu-affinity section.".to_string())
}

pub fn get_worker_cpu_set(suricata_string: &mut Value) -> Result<&mut Value, String> {
    get_cpu_affinity(suricata_string)?
        .get_mut("worker-cpu-set")
        .ok_or("Unable to get worker-cpu-set section.".to_string())
}

pub fn get_interface_specific_cpu_set(
    suricata_string: &mut Value,
) -> Result<&mut Sequence, String> {
    get_worker_cpu_set(suricata_string)?
        .get_mut("interface-specific-cpu-set")
        .ok_or("Unable to get interface-specific-cpu-set section.")?
        .as_sequence_mut()
        .ok_or("Unable to get interface-specific-cpu-set section as sequence.".to_string())
}

pub fn get_af_packet(suricata_string: &mut Value) -> Result<&mut Sequence, String> {
    suricata_string
        .get_mut("af-packet")
        .ok_or("Unable to get af-packet section.")?
        .as_sequence_mut()
        .ok_or("Unable to get af-packet section as sequence.".to_string())
}

pub fn get_dpdk(suricata_string: &mut Value) -> Result<&mut Sequence, String> {
    suricata_string
        .get_mut("dpdk")
        .ok_or("Unable to get dpdk section.")?
        .get_mut("interfaces")
        .ok_or("Unable to get dpdk interfaces section.")?
        .as_sequence_mut()
        .ok_or("Unable to get dpdk interfaces section as sequence.".to_string())
}

pub fn set_interface_specific_section(
    suricata_string: &mut Value,
    suriconf: &Suriconf,
    workers: &mut Vec<u64>,
    datetime: &DateTime<Utc>,
) -> Result<(), String> {
    let worker_set = get_worker_cpu_set(suricata_string)?;

    if worker_set.get_mut("interface-specific-cpu-set").is_none() {
        worker_set
            .as_mapping_mut()
            .ok_or("Unable to parse worker-cpu-set.")?
            .insert(
                Value::String("interface-specific-cpu-set".to_string()),
                Value::Sequence(Sequence::new()),
            );
    }

    let mut map = Mapping::new();

    map.insert(
        Value::String("interface".into()),
        Value::String(suriconf.interface.clone()),
    );

    let mut nic_script = NicScript::create(datetime, &suriconf.res_dir);
    shrink_cpu_set(suriconf, workers, get_ethtool(suriconf), &mut nic_script);
    let cpus = workers.iter().map(|c| Value::Number((*c).into())).collect();

    map.insert(Value::String("cpu".into()), Value::Sequence(cpus));

    map.insert(
        Value::String("mode".into()),
        Value::String("exclusive".into()),
    );

    let mut prio_map = Mapping::new();

    prio_map.insert(
        Value::String("high".into()),
        Value::Sequence(vec![Value::String("all".into())]),
    );

    prio_map.insert(
        Value::String("default".into()),
        Value::String("medium".into()),
    );

    map.insert(Value::String("prio".into()), Value::Mapping(prio_map));

    let interface_value = Value::Mapping(map);

    let worker_set = get_interface_specific_cpu_set(suricata_string)?;
    worker_set.retain(|item| {
        if let Value::Mapping(map) = item {
            match map.get(&Value::String("interface".to_string())) {
                Some(Value::String(interface)) => interface != &suriconf.interface,
                _ => true,
            }
        } else {
            true
        }
    });

    worker_set.push(interface_value);

    set_interface_section(suricata_string, suriconf, workers.to_vec(), &mut nic_script);
    Ok(())
}

pub fn reserve_dpdk_hugepages(
    interface: &str,
    threads: u64,
    rx_descriptors: u64,
    mtu: u64,
    dpdk_hugepages: &str,
    dpdk_hugepages_reset: bool,
    nic_script: &mut NicScript,
) -> Result<(), String> {
    let mbufs_per_thread = (rx_descriptors + 1).next_power_of_two() - 1; // size of rte_ring 
    let mbuf_size = mtu + 2048; // overhead 
    let required = threads as f64 * mbufs_per_thread as f64 * mbuf_size as f64 * 1.2;

    let numa_node = get_numa_node(interface, &CaptureMode::DPDK);

    let meminfo = Meminfo::current().expect("Unable to read meminfo.");
    let page_size = meminfo
        .hugepagesize
        .expect("Unable to get the hugepage size.");

    log::info!("Hugepage size: {page_size} B.");

    let required = (required.ceil() as u64).div_ceil(page_size) * page_size;
    let hugepages_dir = if numa_node < 0 {
        format!("/sys/kernel/mm/hugepages/hugepages-{}kB", page_size / 1024)
    } else {
        format!(
            "/sys/devices/system/node/node{numa_node}/hugepages/hugepages-{}kB",
            page_size / 1024
        )
    };
    let free_hugepages = fs::read_to_string(format!("{hugepages_dir}/free_hugepages"))
        .expect("Unable to read the number of free hugepages.")
        .trim()
        .parse::<u64>()
        .expect("Unable to parse the number of free hugepages.")
        * page_size;
    let nr_hugepages = fs::read_to_string(format!("{hugepages_dir}/nr_hugepages"))
        .expect("Unable to read the number of hugepages.")
        .trim()
        .parse::<u64>()
        .expect("Unable to parse the number of hugepages.")
        * page_size;

    let free_memory = if numa_node < 0 {
        meminfo.mem_free
    } else {
        fs::read_to_string(format!("/sys/devices/system/node/node{numa_node}/meminfo"))
            .expect("Unable to read meminfo of the NUMA node.")
            .lines()
            .find(|line| line.contains("MemFree:"))
            .and_then(|line| line.split_whitespace().nth(3))
            .expect("Unable to find MemFree in meminfo of the NUMA node.")
            .parse::<u64>()
            .expect("Unable to parse MemFree of the NUMA node.")
            * 1024
    };

    let free = free_memory + free_hugepages;

    if required > free {
        return Err(format!(
            "Not enough free memory for DPDK hugepages: required {required} B, free {free} B."
        ));
    }

    let used_hugepages = nr_hugepages.saturating_sub(free_hugepages);
    if used_hugepages > 0 {
        log::warn!(
            "{used_hugepages} B of hugepages are used by other applications, reserving {required} B on top of them."
        );
    }
    let reserve = (used_hugepages + required).to_string();
    let node = numa_node.to_string();
    // let page = format!("{}K", page_size / 1024);

    let mut args = vec![dpdk_hugepages, "--reserve", reserve.as_str(), "--mount"];
    if dpdk_hugepages_reset {
        args.extend(["--clear", "--unmount"]);
    }
    if numa_node >= 0 {
        args.extend(["--node", node.as_str()]);
    }
    nic_script.run("sudo", &args);
    Ok(())
}

pub fn get_dpdk_auto_rx_descriptors(dpdk_testpmd: &str, interface: &str) -> Result<u64, String> {
    let mut child = Command::new("sudo")
        .args([
            dpdk_testpmd,
            "-a",
            interface,
            "--in-memory",
            "--no-huge",
            "-m",
            "256",
            "--",
            "-i",
            "--disable-device-start",
            "--total-num-mbufs",
            "2048",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Unable to run dpdk-testpmd: {e}"))?;

    child
        .stdin
        .take()
        .ok_or("Unable to open stdin of dpdk-testpmd.")?
        .write_all(b"show port info 0\nquit\n")
        .map_err(|e| format!("Unable to write to dpdk-testpmd: {e}"))?;

    let output = child
        .wait_with_output()
        .map_err(|e| format!("Unable to wait for dpdk-testpmd: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);

    if !output.status.success() {
        return Err(format!(
            "dpdk-testpmd failed on {interface}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    let nb_max = match stdout
        .lines()
        .find_map(|line| line.split_once("Max possible number of RXDs per queue:"))
        .and_then(|(_, value)| value.trim().parse::<u64>().ok())
    {
        Some(nb_max) if nb_max > 0 => nb_max,
        _ => {
            return Err(format!(
                "Unable to get the RX descriptor maximum of {interface} from dpdk-testpmd: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
    };

    let rx_descriptors = 1 << (63 - nb_max.leading_zeros());
    log::info!(
        "DPDK interface {interface} supports {nb_max} RX descriptors, auto sets {rx_descriptors}."
    );
    Ok(rx_descriptors)
}

pub fn get_numa_node(interface: &str, capture_mode: &CaptureMode) -> i8 {
    let path = match capture_mode {
        CaptureMode::DPDK => format!("/sys/bus/pci/devices/{interface}/numa_node"),
        CaptureMode::AF_PACKET => format!("/sys/class/net/{interface}/device/numa_node"),
        CaptureMode::PCAP => panic!("The pcap capture mode has no network interface."),
    };
    fs::read_to_string(path)
        .expect("Unable to read NUMA node of the interface.")
        .trim()
        .parse()
        .expect("Unable to parse NUMA node of the interface.")
}

pub fn set_management_set(suricata_string: &mut Value, suriconf: &Suriconf) -> Result<(), String> {
    let management_set = get_cpu_affinity(suricata_string)?
        .get_mut("management-cpu-set")
        .ok_or("Unable to parse management-cpu-set.")?;

    let management_threads: Vec<Value> = suriconf
        .max_cpu_usage_vec
        .get(0..(RECYCLER_START + MANAGER_START) as usize)
        .ok_or("Unable to set manager thread.")?
        .iter()
        .map(|&x| Value::from(x))
        .collect();

    let cpus = management_set
        .get_mut("cpu")
        .ok_or("Unable to get cpus for management-cpu-set.")?;
    *cpus = Value::Sequence(management_threads);
    Ok(())
}

pub struct NicScript {
    file: File,
}

impl NicScript {
    pub fn create(datetime: &DateTime<Utc>, res_dir: &PathBuf) -> Self {
        let mut nic = PathBuf::from(res_dir);

        nic.push(format!(
            "nic_setup{}.sh",
            datetime.format("-%Y-%m-%d-%H:%M:%S")
        ));
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(nic)
            .expect("Unable to create nic_setup.sh.");
        writeln!(file, "#!/bin/bash").expect("Unable to write to bash file.");
        writeln!(file, "set -e").expect("Unable to write to bash file.");
        Self { file }
    }

    fn run(&mut self, cmd: &str, args: &[&str]) -> Output {
        let output = Command::new(cmd)
            .args(args)
            .output()
            .expect("Failed to execute process.");

        if !output.status.success() {
            panic!(
                "Process failed: {cmd} {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }

        let log_line = if cmd == "sudo" && args.get(1) == Some(&"-c") {
            format!("{} sh -c '{}'", cmd, args[2..].join(" "))
        } else {
            format!("{} {}", cmd, args.join(" "))
        };

        writeln!(self.file, "{}", log_line).expect("Unable to write command for NIC to file.");
        output
    }
}

pub fn get_driver(interface: &str, ethtool: &str, nic_script: &mut NicScript) -> String {
    let output: Output = nic_script.run("sudo", &[ethtool, "-i", interface]);

    let mut driver: Option<String> = None;

    for line in output.stdout.lines() {
        let line = line.expect("Unable to get line from stdout.");

        if line.starts_with("driver:") {
            if let Some(value) = line.split(':').last() {
                driver = Some(value.trim().to_string())
            }
        }

        if line.starts_with("version:") {
            break;
        }
    }

    match driver {
        Some(driver) => driver,
        None => {
            panic!("Unable to get driver.")
        }
    }
}

pub fn get_mlx5_netdev(pci: &str) -> String {
    fs::read_dir(format!("/sys/bus/pci/devices/{pci}/net"))
        .expect("Unable to find kernel interface of PCI device.")
        .next()
        .expect("PCI device has no kernel interface.")
        .expect("Unable to read kernel interface entry.")
        .file_name()
        .into_string()
        .expect("Kernel interface name is not valid UTF-8.")
}

pub fn dpdk_tuning(netdev: &str, ethtool: &str, nic_script: &mut NicScript) {
    nic_script.run("sudo", &[ethtool, "-A", netdev, "rx", "off", "tx", "off"]);
}

pub fn af_packet_tuning(
    interface: &str,
    threads: u64,
    ethtool: &str,
    ip: &str,
    nic_script: &mut NicScript,
) {
    nic_script.run("sudo", &["sysctl", "-w", "net.core.rmem_max=268435456"]);
    nic_script.run(
        "sudo",
        &["sysctl", "-w", "net.core.netdev_max_backlog=16384"],
    );

    let driver = get_driver(interface, ethtool, nic_script);

    nic_script.run(
        "sudo",
        &[
            format!("{ip}").as_str(),
            "link",
            "set",
            format!("{interface}").as_str(),
            "down",
        ],
    );
    nic_script.run(
        "sudo",
        &[
            format!("{ethtool}").as_str(),
            "-X",
            format!("{interface}").as_str(),
            "default",
        ],
    );
    nic_script.run(
        "sudo",
        &[
            format!("{ethtool}").as_str(),
            "-L",
            interface,
            "combined",
            &threads.to_string(),
        ],
    );
    nic_script.run(
        "sudo",
        &[
            format!("{ethtool}").as_str(),
            "-K",
            interface,
            "rxhash",
            "on",
        ],
    );

    if driver != "mlx5_core" {
        nic_script.run(
            "sudo",
            &[
                format!("{ethtool}").as_str(),
                "-K",
                interface,
                "ntuple",
                "on",
            ],
        );
    }

    nic_script.run(
        "sudo",
        &[
            format!("{ip}").as_str(),
            "link",
            "set",
            format!("{interface}").as_str(),
            "up",
        ],
    );

    let mut output: Output = nic_script.run(
        "sudo",
        &[
            format!("{ethtool}").as_str(),
            "-x",
            format!("{interface}").as_str(),
        ],
    );

    let mut found = false;
    let mut rss_length: Option<usize> = None;

    for line in output.stdout.lines() {
        let line = line.expect("Unable to get line from stdout.");

        if found {
            let value = line.trim();
            let hex_pairs = value.split(':');
            rss_length = Some(hex_pairs.count());
            found = false;
        }

        if line.starts_with("RSS hash key:") {
            found = true;
        }
    }

    let rss_length = match rss_length {
        Some(rss_length) => rss_length,
        None => {
            panic!("Unable to get RSS length.")
        }
    };

    let mut hash_key = String::new();
    for i in 0..rss_length {
        if i % 2 == 0 {
            hash_key.push_str("6D");
        } else {
            hash_key.push_str("5A");
        }

        if i + 1 != rss_length {
            hash_key.push_str(":")
        }
    }

    nic_script.run(
        "sudo",
        &[
            format!("{ethtool}").as_str(),
            "-X",
            interface,
            "hkey",
            hash_key.as_str(),
            "equal",
            format!("{threads}").as_str(),
        ],
    );
    nic_script.run(
        "sudo",
        &[
            format!("{ethtool}").as_str(),
            "-A",
            interface,
            "rx",
            "off",
            "tx",
            "off",
        ],
    );
    nic_script.run(
        "sudo",
        &[
            format!("{ethtool}").as_str(),
            "-C",
            interface,
            "adaptive-rx",
            "off",
            "adaptive-tx",
            "off",
            "rx-usecs",
            "125",
        ],
    );

    output = nic_script.run("sudo", &[format!("{ethtool}").as_str(), "-g", interface]);

    let mut found = false;
    let mut rx_descriptors_max: Option<u64> = None;

    for line in output.stdout.lines() {
        let line = line.expect("Unable to get line from stdout.");
        if line.starts_with("Pre-set maximums:") {
            found = true;
            continue;
        }

        if line.starts_with("Current hardware settings:") {
            break;
        }

        if found && line.starts_with("RX:") {
            if let Some(value) = line.split(':').last() {
                rx_descriptors_max = value.trim().parse::<u64>().ok();
            }
        }
    }

    let rx_descriptors_max = match rx_descriptors_max {
        Some(rx_descriptors_max) => rx_descriptors_max,
        None => {
            panic!("Unable to get RSS queue maximum.")
        }
    };

    nic_script.run(
        "sudo",
        &[
            format!("{ethtool}").as_str(),
            "-G",
            interface,
            "rx",
            format!("{rx_descriptors_max}").as_str(),
        ],
    );
    nic_script.run(
        "sudo",
        &[
            format!("{ethtool}").as_str(),
            "-X",
            interface,
            "hfunc",
            "toeplitz",
        ],
    );

    let protos = ["tcp4", "udp4", "tcp6", "udp6"];

    for proto in protos {
        nic_script.run(
            "sudo",
            &[
                format!("{ethtool}").as_str(),
                "-N",
                interface,
                "rx-flow-hash",
                proto,
                "sdfn",
            ],
        );
    }
}

pub fn set_rss(interface: &str, threads: u64, ethtool: &str, nic_script: &mut NicScript) -> u64 {
    let ethtool_l = nic_script.run("sudo", &[format!("{ethtool}").as_str(), "-l", interface]);

    let mut found = false;
    let mut combined_max: Option<u64> = None;

    for line in ethtool_l.stdout.lines() {
        let line = line.expect("Unable to get line from stdout.");
        if line.starts_with("Pre-set maximums:") {
            found = true;
            continue;
        }

        if line.starts_with("Current hardware settings:") {
            break;
        }

        if found && line.starts_with("Combined:") {
            if let Some(value) = line.split(':').last() {
                combined_max = value.trim().parse::<u64>().ok();
            }
        }
    }

    let combined_max = match combined_max {
        Some(combined_max) => combined_max,
        None => {
            panic!("Unable to get RSS queue maximum.")
        }
    };

    if combined_max < threads {
        log::warn!("Shrinking the CPU set to match the RSS queues: {combined_max}.");
        threads - combined_max
    } else {
        0
    }
}

pub fn set_hard_irq(interface: &str, cpus: &Vec<u64>, nic_script: &mut NicScript) {
    let irqs = nic_script.run(
        "ls",
        &[format!("/sys/class/net/{interface}/device/msi_irqs/").as_str()],
    );

    if !irqs.status.success() {
        panic!("Process failed.");
    }

    let output_str = String::from_utf8(irqs.stdout).expect("Invalid UTF-8.");
    let mut irqs: Vec<u64> = output_str
        .lines()
        .filter_map(|line| line.parse::<u64>().ok())
        .collect();
    irqs.sort();

    for (cpu, irq) in cpus.iter().zip(irqs.iter()) {
        nic_script.run(
            "sudo",
            &[
                "sh",
                "-c",
                format!("echo {} > /proc/irq/{irq}/smp_affinity_list", cpu).as_str(),
            ],
        );
    }
    nic_script.run("sudo", &["sh", "-c", format!("for RX_QUEUE in /sys/class/net/{interface}/queues/rx-*; do echo 0 > $RX_QUEUE/rps_cpus; done").as_str()]);
}

pub fn disable_irqbalance(nic_script: &mut NicScript) {
    nic_script.run("sudo", &["systemctl", "stop", "irqbalance"]);
}

pub fn disable_offloading(interface: &str, ethtool: &str, nic_script: &mut NicScript) {
    let offloads = [
        "rx", "tx", "tso", "gro", "lro", "tx", "sg", "txvlan", "rxvlan",
    ];
    for offload in offloads {
        nic_script.run(
            "sudo",
            &[
                format!("{ethtool}").as_str(),
                "-K",
                format!("{interface}").as_str(),
                offload,
                "off",
            ],
        );
    }
}

fn get_ethtool(suriconf: &Suriconf) -> &str {
    suriconf
        .ethtool_bin
        .as_ref()
        .expect("Unable to get path to Ethtool.")
        .to_str()
        .expect("Unable to transform path to Ethtool to str.")
}

fn get_dpdk_hugepages(suriconf: &Suriconf) -> &str {
    suriconf
        .dpdk_hugepages_bin
        .as_ref()
        .expect("Unable to get path to dpdk-hugepages.py.")
        .to_str()
        .expect("Unable to transform path to dpdk-hugepages.py to str.")
}

fn get_dpdk_testpmd(suriconf: &Suriconf) -> &str {
    suriconf
        .dpdk_testpmd_bin
        .as_ref()
        .expect("Unable to get path to dpdk-testpmd.")
        .to_str()
        .expect("Unable to transform path to dpdk-testpmd to str.")
}

fn get_ip(suriconf: &Suriconf) -> &str {
    suriconf
        .ip_bin
        .as_ref()
        .expect("Unable to get path to IP.")
        .to_str()
        .expect("Unable to transform path to Ip to str.")
}

pub fn shrink_cpu_set(
    suriconf: &Suriconf,
    cpus: &mut Vec<u64>,
    ethtool: &str,
    nic_script: &mut NicScript,
) {
    let interface = match suriconf.capture_mode {
        CaptureMode::DPDK => get_mlx5_netdev(&suriconf.interface),
        _ => suriconf.interface.clone(),
    };

    let shrink = set_rss(&interface, cpus.len() as u64, ethtool, nic_script);
    if shrink != 0 {
        // remove cpus to match RSS queues
        cpus.drain(0..shrink as usize);
    };
}

pub fn set_interface_section(
    suricata_string: &mut Value,
    suriconf: &Suriconf,
    cpus: Vec<u64>,
    nic_script: &mut NicScript,
) {
    match suriconf.capture_mode {
        CaptureMode::AF_PACKET => {
            let ethtool = get_ethtool(suriconf);
            disable_offloading(&suriconf.interface, ethtool, nic_script);

            disable_irqbalance(nic_script);
            let ip = get_ip(suriconf);
            af_packet_tuning(
                &suriconf.interface,
                cpus.len() as u64,
                ethtool,
                ip,
                nic_script,
            );
            set_hard_irq(&suriconf.interface, &cpus, nic_script);

            let af_packet = get_root_mapping(suricata_string)
                .and_then(|root| set_sequence_section(root, "af-packet"))
                .expect("Unable to get af-packet section.");

            set_interface_entry(
                af_packet,
                &suriconf.interface,
                cpus.len(),
                [
                    ("tpacket-v3", Value::String("yes".to_string())),
                    ("mmap-locked", Value::String("yes".to_string())),
                    ("cluster-type", Value::String("cluster_qm".to_string())),
                    ("cluster-id", Value::Number(99.into())),
                    ("ring-size", Value::Number(100000.into())),
                    ("block-size", Value::Number(1048576.into())),
                ],
            )
            .expect("Unable to set af-packet interface.");
        }
        CaptureMode::DPDK => {
            dpdk_tuning(
                &get_mlx5_netdev(&suriconf.interface),
                get_ethtool(suriconf),
                nic_script,
            );

            let dpdk = get_root_mapping(suricata_string)
                .and_then(|root| set_mapping_section(root, "dpdk", []))
                .expect("Unable to get dpdk section.");

            // Suricata does not start in the DPDK mode without dpdk.eal-params.
            let eal_params = set_mapping_section(
                dpdk,
                "eal-params",
                [("proc-type", Value::String("primary".to_string()))],
            )
            .expect("Unable to set dpdk eal-params section.");

            eal_params.insert(
                Value::String("allow".to_string()),
                // TODO: temporary fix
                Value::Sequence(vec![Value::String(format!(
                    "{},txq_mem_algn=0",
                    suriconf.interface
                ))]),
            );

            let dpdk_interfaces = set_sequence_section(dpdk, "interfaces")
                .expect("Unable to get dpdk interfaces section.");

            dpdk_interfaces.retain(|v| {
                v["interface"] == suriconf.interface.as_str() || v["interface"] == "default"
            });

            set_interface_entry(
                dpdk_interfaces,
                &suriconf.interface,
                cpus.len(),
                [
                    ("rx-descriptors", Value::String("auto".to_string())),
                    ("checksum-checks-offload", Value::Bool(true)),
                    ("interrupt-mode", Value::Bool(true)),
                    ("tx-descriptors", Value::String("auto".to_string())),
                    ("mempool-size", Value::String("auto".to_string())),
                    ("mempool-cache-size", Value::String("auto".to_string())),
                ],
            )
            .expect("Unable to set dpdk interface.");

            // mtu set by the user stays
            let mtu = dpdk_interfaces
                .iter_mut()
                .find(|v| v["interface"] == suriconf.interface.as_str())
                .and_then(Value::as_mapping_mut)
                .expect("Unable to find dpdk interface.")
                .entry(Value::String("mtu".to_string()))
                .or_insert(Value::Number(MTU.into()))
                .as_u64()
                .expect("Unable to get mtu of the dpdk interface.");

            // rx-descriptors is set to auto
            let rx_descriptors =
                get_dpdk_auto_rx_descriptors(get_dpdk_testpmd(suriconf), &suriconf.interface)
                    .expect("Unable to get the auto RX descriptors.");
            reserve_dpdk_hugepages(
                &suriconf.interface,
                cpus.len() as u64,
                rx_descriptors,
                mtu,
                get_dpdk_hugepages(suriconf),
                suriconf.dpdk_hugepages_reset,
                nic_script,
            )
            .expect("Unable to reserve DPDK hugepages.");
        }
        CaptureMode::PCAP => {}
    }
}
