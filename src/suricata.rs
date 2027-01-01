/*
Author(s): Eliška Červinková <eliska.cervinkova@cesnet.cz>
Copyright: (C) 2026 CESNET, z.s.p.o.
SPDX-License-Identifier: BSD-3-Clause

This file executes Suricata.
*/

const PIDFILE: &str = "/var/run/suriconf_suricata.pid";

use crate::json::{CpuThread, check_emergency};
use crate::structures::{CaptureMode, CreatedLogs, Modules, SuricataAgain, SystemVar, Thread};
use crate::yaml::{Suriconf, emergency_check_memcap};
use crate::{FLOW_WINDOW, MIN_RUN};
use crossbeam_channel::{Receiver, bounded, select, tick};
use is_executable::IsExecutable;
use procfs::process::Process;
use signal_hook::consts::SIGINT;
use signal_hook::iterator::Signals;
use std::ffi::OsString;
use std::io;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::Stdio;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::{fs, thread};

pub fn execute_suricata<'a>(
    suriconf: &Suriconf,
    logs: &mut CreatedLogs,
    options: &Vec<String>,
) -> Option<(SystemVar, SuricataAgain)> {
    if suriconf.capture_mode == CaptureMode::PCAP {
        return execute_suricata_pcap(suriconf, logs, options);
    }

    let sys = Arc::new(Mutex::new(SystemVar::default()));
    let sys_thread1 = Arc::clone(&sys);
    let sys_thread2 = Arc::clone(&sys);

    let kill = Arc::new(AtomicBool::new(false));
    let kill_thread1 = Arc::clone(&kill);
    let kill_thread2 = Arc::clone(&kill);

    let mut suricata_again = SuricataAgain::default();

    let mut vec_of_sur_cmd: Vec<OsString> = vec![];
    match delete_pid_file() {
        Err(e) => {
            panic!("{e}");
        }
        Ok(()) => {}
    };

    set_pid_file(&mut vec_of_sur_cmd);
    set_log_dir(suriconf, &mut vec_of_sur_cmd);
    get_capture_mode(suriconf, &mut vec_of_sur_cmd);

    if cfg!(target_os = "windows") {
        todo!()
    } else {
        if !suriconf.suricata_bin.is_executable() {
            panic!("Suricata is not executable.");
        }

        let ctrl_c_events = if let Ok(receiver) = ctrl_channel() {
            receiver
        } else {
            panic!("Cannot create Ctrl+C handler.");
        };

        let ctrl_c_events_thread1 = ctrl_c_events.clone();
        let ctrl_c_events_thread2 = ctrl_c_events.clone();

        let mut child = spawn_suricata(suriconf, logs, &vec_of_sur_cmd, options);

        let suri_pid = match wait_on_suricata_start(&suriconf.socket, &mut child) {
            Ok(pid) => pid,
            Err(e) => {
                kill_suricata(&mut child);
                panic!("{e}")
            }
        };

        let timeout = Duration::from_secs(suriconf.preconf_time);
        let start = std::time::Instant::now();
        let ticks_thread1 = tick(Duration::from_millis(100));
        let ticks_thread2 = tick(Duration::from_millis(100));
        let cpu_usage_ticks = tick(Duration::from_secs(FLOW_WINDOW));
        let nic_usage_ticks = tick(Duration::from_secs(FLOW_WINDOW));

        let interface = suriconf.interface.clone();

        let ethtool = if suriconf.capture_mode == CaptureMode::AF_PACKET
            && suriconf.modules.contains(&Modules::CpuAffinity)
        {
            suriconf.ethtool_bin.clone()
        } else {
            None
        };

        let cpu_usage_thread = thread::spawn(move || {
            loop {
                select! {
                 recv(cpu_usage_ticks) -> _ => {
                        let mut sys = sys_thread1.lock().expect("Unable to lock SystemVar.");
                        get_cpu_usage(&mut sys);
                }

                recv(ticks_thread1) -> _ => {
                        if kill_thread1.load(Ordering::SeqCst) {
                               break;
                         }
                    }

                recv(ctrl_c_events_thread1) -> _ => {
                   break;
                }

                }
            }
        });

        let nic_thread = thread::spawn(move || {
            let interface_str = interface.as_str();
            let ethtool_str = ethtool.as_ref().map(|ethtool| {
                ethtool
                    .to_str()
                    .expect("Unable to get Ethtool path as str.")
            });
            loop {
                select! {
                 recv(nic_usage_ticks) -> _ => {
                        if let Some(ethtool_str) = ethtool_str {
                            let mut sys = sys_thread2.lock().expect("Unable to lock SystemVar.");
                            get_ethtool_stats(&mut sys, interface_str,ethtool_str)
                        }
                }

                recv(ticks_thread2) -> _ => {
                        if kill_thread2.load(Ordering::SeqCst) {
                               break;
                         }
                    }

                recv(ctrl_c_events_thread2) -> _ => {
                   break;
                }

                }
            }
        });

        let ticks = tick(Duration::from_millis(100));
        let emergency_ticks = tick(Duration::from_secs(FLOW_WINDOW));

        loop {
            select! {
                recv(emergency_ticks) -> _ => {
                    if check_emergency(&logs.stats) {
                        let mut sys = sys.lock().expect("Unable to lock SystemVar.");
                        if sys.threads.is_empty() {
                            get_cpu_usage(&mut sys);
                        }
                        get_cores_with_threads(suri_pid, &mut sys);
                        emergency_check_memcap(logs, suriconf.max_memory_usage, get_workers(&mut sys));
                        suricata_again = SuricataAgain::RunAgain;
                        kill_suricata(&mut child);
                        kill.store(true, Ordering::SeqCst);
                        break;
                    }
                }

                recv(ticks) -> _ => {

                    if start.elapsed() >= timeout {
                        let mut sys = sys.lock().expect("Unable to lock SystemVar.");
                        get_cores_with_threads(suri_pid, &mut sys);
                        kill_suricata(&mut child);
                        kill.store(true, Ordering::SeqCst);
                        break;
                    }

                    match child.try_wait() {
                        Ok(Some(_)) => {
                            kill.store(true, Ordering::SeqCst);
                            break;
                        }
                        Ok(None) => {}
                        Err(e) => {
                            kill_suricata(&mut child);
                            kill.store(true, Ordering::SeqCst);
                            panic!("Unable to get Suricata status: {e}");
                        }
                    }
                }

                recv(ctrl_c_events) -> _ => {
                    log::debug!("Ctrl+C pressed.");
                    kill_suricata(&mut child);
                    return None;
                }
            }
        }
        cpu_usage_thread.join().expect("Cpu_usage_thread panic.");
        nic_thread.join().expect("Nic_thread panic.");
    }

    let sys = Arc::try_unwrap(sys)
        .expect("Arc still has multiple owners with SystemVar.")
        .into_inner()
        .expect("Unable to get SystemVar behind Mutex.");

    Some((sys, suricata_again))
}

fn execute_suricata_pcap(
    suriconf: &Suriconf,
    logs: &mut CreatedLogs,
    options: &Vec<String>,
) -> Option<(SystemVar, SuricataAgain)> {
    if !suriconf.suricata_bin.is_executable() {
        panic!("Suricata is not executable.");
    }

    let mut vec_of_sur_cmd: Vec<OsString> = vec![];
    set_log_dir(suriconf, &mut vec_of_sur_cmd);
    get_capture_mode(suriconf, &mut vec_of_sur_cmd);

    let ctrl_c_events = if let Ok(receiver) = ctrl_channel() {
        receiver
    } else {
        panic!("Cannot create Ctrl+C handler.");
    };

    let mut child = spawn_suricata(suriconf, logs, &vec_of_sur_cmd, options);

    let ticks = tick(Duration::from_millis(100));
    let status = loop {
        select! {
            recv(ticks) -> _ => {
                match child.try_wait() {
                    Ok(Some(status)) => break status,
                    Ok(None) => {}
                    Err(e) => {
                        kill_suricata(&mut child);
                        panic!("Unable to get Suricata status: {e}");
                    }
                }
            }

            recv(ctrl_c_events) -> _ => {
                log::debug!("Ctrl+C pressed.");
                kill_suricata(&mut child);
                return None;
            }
        }
    };

    if !status.success() {
        panic!("Suricata failed to read the pcap ({status}), run with -vv to see its output.");
    }

    let mut sys = SystemVar::default();
    // The single runmode always runs exactly one worker thread. The core is not used when reading a pcap.
    sys.threads = vec![Thread {
        name: vec!["W#01".to_string()],
        core_id: 0,
        cpu_usage: vec![],
    }];

    let mut suricata_again = SuricataAgain::default();
    if check_emergency(&logs.stats) {
        emergency_check_memcap(logs, suriconf.max_memory_usage, get_workers(&mut sys));
        suricata_again = SuricataAgain::RunAgain;
    }

    Some((sys, suricata_again))
}

fn spawn_suricata(
    suriconf: &Suriconf,
    logs: &CreatedLogs,
    vec_of_sur_cmd: &[OsString],
    options: &[String],
) -> Child {
    let mut command = Command::new("sudo");
    command.arg("-n");
    if suriconf.tmalloc {
        let tmalloc_path = suriconf
            .tmalloc_path
            .as_ref()
            .expect("Unable to get path to the tmalloc library.");
        command.arg(format!("LD_PRELOAD={}", tmalloc_path.display()));
    }

    let mut child = command
        .arg(&suriconf.suricata_bin)
        .arg("-c")
        .arg(&logs.suri_configuration)
        .args(vec_of_sur_cmd)
        .args(options)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Failed to execute process.");

    log_stderr(&mut child);
    child
}

fn log_stderr(child: &mut Child) {
    let stderr = child.stderr.take().expect("Failed to open stderr");
    thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut line = Vec::new();
        loop {
            line.clear();
            match reader.read_until(b'\n', &mut line) {
                Ok(0) => break,
                Ok(_) => log::debug!("{}", String::from_utf8_lossy(&line).trim_end()),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    log::warn!("Unable to read Suricata stderr: {e}");
                    break;
                }
            }
        }
    });
}

pub fn get_capture_mode(suriconf: &Suriconf, vec_of_sur_cmd: &mut Vec<OsString>) {
    match suriconf.capture_mode {
        CaptureMode::AF_PACKET => {
            vec_of_sur_cmd.push(format!("--af-packet={}", suriconf.interface).into());
        }
        CaptureMode::DPDK => {
            vec_of_sur_cmd.push("--dpdk".into());
        }
        CaptureMode::PCAP => {
            let pcap = suriconf
                .pcap_file
                .as_ref()
                .expect("Unable to get pcap_file.");
            vec_of_sur_cmd.push("-r".into());
            vec_of_sur_cmd.push(pcap.into());
            vec_of_sur_cmd.push("--runmode=single".into());
        }
    }
}

pub fn set_log_dir(suriconf: &Suriconf, vec_of_sur_cmd: &mut Vec<OsString>) {
    vec_of_sur_cmd.push("-l".into());
    vec_of_sur_cmd.push((&suriconf.log_dir).into());
}

pub fn delete_pid_file() -> io::Result<()> {
    let status = Command::new("sudo")
        .arg("-n")
        .arg("rm")
        .arg("-f")
        .arg(PIDFILE)
        .status()?;

    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other("Failed to delete Suricata PID file."))
    }
}

pub fn set_pid_file(vec_of_sur_cmd: &mut Vec<OsString>) {
    vec_of_sur_cmd.push("--pidfile".into());
    vec_of_sur_cmd.push(PIDFILE.into());
}

pub fn get_cpu_usage(sys: &mut SystemVar) {
    sys.sys.refresh_cpu_usage();

    for cpu in sys.sys.cpus() {
        let core_id: u32 = cpu.name()[3..].parse().expect("Unable to get cpu name.");
        if let Some(thread) = sys.threads.iter_mut().find(|t| t.core_id == core_id) {
            thread.cpu_usage.push(cpu.cpu_usage())
        } else {
            sys.threads.push(Thread {
                name: vec![],
                core_id,
                cpu_usage: vec![cpu.cpu_usage()],
            });
        }
    }
}

pub fn get_ethtool_stats(sys: &mut SystemVar, interface: &str, ethtool: &str) {
    let mut rx_dropped: u64 = 0;
    let mut rx_dropped_nic: u64 = 0;

    let output = Command::new("sudo")
        .arg(&ethtool)
        .arg("-S")
        .arg(&interface)
        .output()
        .expect("Failed to execute ethtool");

    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        rx_dropped = stdout
            .lines()
            .find(|line| line.contains("rx_dropped"))
            .and_then(|line| line.split_whitespace().nth(1))
            .unwrap_or("0")
            .parse::<u64>()
            .unwrap_or(0);
    } else {
        rx_dropped = 0;
    }

    if let Some(rx_dropped_stat) = sys.ethtool_stat.iter_mut().find(|t| t.name == "rx_dropped") {
        rx_dropped_stat.value.push(rx_dropped);
    } else {
        sys.ethtool_stat.push(CpuThread {
            name: "rx_dropped".to_string(),
            value: vec![rx_dropped],
        })
    }

    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        rx_dropped_nic = stdout
            .lines()
            .find(|line| line.contains("rx_dropped_nic"))
            .and_then(|line| line.split_whitespace().nth(1))
            .unwrap_or("0")
            .parse::<u64>()
            .unwrap_or(0);
    } else {
        rx_dropped_nic = 0;
    }

    if let Some(rx_dropped_nic_stat) = sys
        .ethtool_stat
        .iter_mut()
        .find(|t| t.name == "rx_dropped_nic")
    {
        rx_dropped_nic_stat.value.push(rx_dropped_nic);
    } else {
        sys.ethtool_stat.push(CpuThread {
            name: "rx_dropped_nic".to_string(),
            value: vec![rx_dropped_nic],
        })
    }
}

pub fn get_workers(sys: &mut SystemVar) -> u64 {
    let mut workers: u64 = 0;

    for thread in &sys.threads {
        workers += thread
            .name
            .iter()
            .filter(|name| name.starts_with("W#"))
            .count() as u64;
    }
    workers
}

fn wait_on_suricata_start(socket: &PathBuf, child: &mut Child) -> Result<i32, String> {
    let mut suri_pid: Option<i32> = None;

    for _ in 0..20 {
        if let Ok(content) = fs::read_to_string(PIDFILE) {
            if let Ok(pid) = content.trim().parse::<i32>() {
                if let Ok(comm) = fs::read_to_string(format!("/proc/{}/comm", pid)) {
                    if comm.trim() == "Suricata-Main" {
                        suri_pid = Some(pid);
                    }
                }
            }
        }

        if let Some(status) = child.try_wait().expect("Unable to get Suricata status.") {
            return Err(format!(
                "Suricata exited during startup with status: {status}."
            ));
        }

        if suri_pid.is_some() {
            break;
        }

        thread::sleep(Duration::from_millis(1000));
    }

    let pid = match suri_pid {
        Some(pid) => pid,
        None => return Err("Suricata process not found.".into()),
    };

    let socket = socket.to_str().ok_or("Socket path is not valid UTF-8.")?;

    for _ in 0..120 {
        let output = Command::new("sudo")
            .arg("-n")
            .arg("suricatasc")
            .arg("-c")
            .arg("uptime")
            .arg(socket)
            .output()
            .map_err(|e| format!("Unable to execute Suricata socket control tool: {e}"))?;

        if output.status.success() {
            return Ok(pid);
        }

        if let Some(status) = child.try_wait().expect("Unable to get Suricata status.") {
            return Err(format!(
                "Suricata exited during startup with status: {status}."
            ));
        }

        thread::sleep(Duration::from_millis(1000));
    }

    Err("Suricata could not start.".into())
}

fn get_cores_with_threads(suri_pid: i32, sys: &mut SystemVar) {
    let proc = Process::new(suri_pid).expect("Unable to create process.");
    let tasks = proc.tasks().expect("Unable to get process tasks.");

    for task in tasks {
        let stat = task
            .expect("Unable to get task.")
            .stat()
            .expect("Unable to get stat.");
        if let Some(thread) = sys
            .threads
            .iter_mut()
            .find(|t| t.core_id == stat.processor.expect("Unable to get specific core.") as u32)
        {
            thread.name.push(stat.comm);
        }
    }
}

pub fn kill_suricata(child: &mut Child) {
    let end_timeout = Duration::from_secs(300);
    let pid = child.id();
    let mut output = Command::new("sudo")
        .arg("pkill")
        .arg("Suricata-Main")
        .status()
        .expect("Unable to pkill Suricata-Main (SIGTERM).");

    if !output.success() {
        panic!("Process failed.");
    }

    let end_start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                log::debug!("Process exited after SIGTERM.");
                return;
            }
            Ok(None) if end_start.elapsed() < end_timeout => {
                thread::sleep(Duration::from_millis(100));
            }
            Ok(None) => {
                log::debug!("Still alive, killing pid {}.", pid);
                break;
            }
            Err(e) => {
                log::warn!("Unable to get Suricata status ({e}), killing pid {pid}.");
                break;
            }
        }
    }

    output = Command::new("sudo")
        .arg("pkill")
        .arg("-SIGKILL")
        .arg("Suricata-Main")
        .status()
        .expect("Unable to pkill Suricata-Main (SIGKILL).");

    if !output.success() {
        panic!("Process failed.");
    }
}

pub fn ctrl_channel() -> anyhow::Result<Receiver<()>> {
    let (sender, receiver) = bounded(100);
    let mut signals = Signals::new([SIGINT])?;

    thread::spawn(move || {
        for _ in signals.forever() {
            let _ = sender.send(());
        }
    });
    Ok(receiver)
}

pub fn check_build_info(suriconf: &Suriconf) -> Result<String, String> {
    let output = Command::new(&suriconf.suricata_bin)
        .arg("--build-info")
        .output()
        .map_err(|e| format!("Unable to execute Suricata to read its build info: {e}"))?;

    if !output.status.success() {
        return Err(format!(
            "Suricata exited with {} while reading its build info: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    let build_info = String::from_utf8_lossy(&output.stdout).into_owned();

    let mut missing: Vec<&str> = vec![];

    // Without detection Suricata runs no rules, so the measured load would be unrealistically low.
    if !build_info_supports(&build_info, "Detection enabled") {
        missing.push("Detection");
    }

    match suriconf.capture_mode {
        CaptureMode::AF_PACKET => {
            if !build_info_supports(&build_info, "AF_PACKET support") {
                missing.push("AF_PACKET");
            }
            // Suriconf sets af-packet cluster-type to cluster_qm, which needs packet fanout.
            if !build_info_has_feature(&build_info, "HAVE_PACKET_FANOUT") {
                missing.push("AF_PACKET fanout");
            }
        }
        CaptureMode::DPDK => {
            if !build_info_supports(&build_info, "DPDK support") {
                missing.push("DPDK");
            }
        }
        CaptureMode::PCAP => {}
    }

    // Live capture modes are controlled through the Suricata unix socket.
    if suriconf.capture_mode != CaptureMode::PCAP
        && !build_info_supports(&build_info, "Unix socket enabled")
    {
        missing.push("Unix socket");
    }

    if !missing.is_empty() {
        return Err(format!(
            "Suricata was built without required support: {}.",
            missing.join(", ")
        ));
    }

    // Debug and profiling code slows Suricata down even when it is turned off at runtime.
    let slow_build_flags: Vec<&str> = [
        "Debug output enabled",
        "Debug validation enabled",
        "Profiling enabled",
        "Profiling locks enabled",
        "Profiling rules enabled",
    ]
    .into_iter()
    .filter(|label| build_info_supports(&build_info, label))
    .collect();

    if !slow_build_flags.is_empty() {
        log::warn!(
            "Suricata was built with: {}. It runs slower, so the recommended configuration may be oversized.",
            slow_build_flags.join(", ")
        );
    }

    if build_info_supports(&build_info, "GCC march native enabled") {
        log::info!(
            "Suricata was built with -march=native. Results apply only to CPUs of the same type as the build host."
        );
    }

    Ok(build_info)
}

pub fn build_info_supports(build_info: &str, label: &str) -> bool {
    build_info
        .lines()
        .find(|line| line.trim_start().starts_with(label))
        .and_then(|line| line.split(':').nth(1))
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("yes"))
}

fn build_info_has_feature(build_info: &str, feature: &str) -> bool {
    build_info
        .lines()
        .find_map(|line| line.trim_start().strip_prefix("Features:"))
        .is_some_and(|features| features.split_whitespace().any(|f| f == feature))
}

pub fn check_min_suricata_runtime_for_modules(suriconf: &Suriconf) {
    if suriconf.modules.contains(&Modules::FlowThreads) && MIN_RUN > suriconf.preconf_time {
        panic!(
            "Unable to execute Suricata and have enough samples from preconfiguration, \
            FlowThreads module needs at least 6 minutes."
        )
    }
}
