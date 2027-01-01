/*
Author(s): Eliška Červinková <eliska.cervinkova@cesnet.cz>
Copyright: (C) 2026 CESNET, z.s.p.o.
SPDX-License-Identifier: BSD-3-Clause

This file represents a CPU affinity module.
*/

use crate::json::CpuThread;
use crate::module::Module;
use crate::structures::{Analysis, Answer, CaptureMode, Change, Keys};
use crate::suricata_tun::{self, NicScript};
use crate::yaml;
use crate::{CPU_MULTIPLIER, CPU_USAGE};
use chrono::{DateTime, Utc};
use itertools::izip;
use serde_json::{Number, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[derive(Debug)]
pub struct CpuAffinityModule {
    pub questions: HashMap<Keys, Value>, // changed
    pub debug: bool,
}

impl Module for CpuAffinityModule {
    fn new(_analysis: &Analysis, debug: bool) -> Self {
        let keys = [
            Keys::threads_stat,
            Keys::wrk_cpu_set,
            Keys::max_cpu_usage_vec,
            Keys::interface,
            Keys::capture_mode,
            Keys::ethtool,
            Keys::capture_kernel_drops,
            Keys::capture_kernel_packets,
            Keys::capture_errors,
            Keys::capture_packets,
            Keys::capture_rx_errors,
            Keys::capture_tx_errors,
            Keys::capture_dpdk_imissed,
            Keys::capture_dpdk_no_mbufs,
            Keys::capture_dpdk_ierrors,
            Keys::capture_dpdk_segmented_drops,
            Keys::capture_dpdk_segmented_too_large,
            Keys::capture_dpdk_shared_mbuf_drops,
            Keys::decoder_pkts,
            Keys::decoder_invalid,
            Keys::ethtool_stat,
            Keys::flow_managers,
            Keys::flow_recyclers,
            Keys::af_packet_interface_threads,
            Keys::dpdk_interface_threads,
            Keys::dpdk_interface_mtu,
            Keys::dpdk_hugepages_bin,
            Keys::dpdk_testpmd_bin,
            Keys::dpdk_hugepages_reset,
            Keys::datetime,
            Keys::ip,
            Keys::res_dir,
        ];

        let questions: HashMap<Keys, Value> = keys.into_iter().map(|k| (k, Value::Null)).collect();

        Self { questions, debug }
    }

    fn questions(&self) -> &HashMap<Keys, Value> {
        &self.questions
    }

    fn main(&mut self, answers: &Vec<Answer<'_>>) -> Vec<Change> {
        let capture_mode = self.get_capture_mode(answers);
        self.check_drop_rate(answers);
        self.check_rss_balancing(answers);

        if capture_mode == CaptureMode::AF_PACKET {
            self.check_kernel_queue_and_rx_descriptors(answers);
            //self.check_nic_warning_counter(answers);
        }

        let average_packets_for_percent_cpu_usage =
            self.analyze_average_packets_for_percent_cpu_usage(answers) as f64;
        let all_packets = self.analyze_all_capture_packets_for_decoding(answers) as f64;
        if self.debug {
            log::debug!(
                "Average_packets_for_percent_cpu_usage: {average_packets_for_percent_cpu_usage}, all_packets: {all_packets}."
            );
        }
        let new_workers =
            (all_packets / (average_packets_for_percent_cpu_usage * CPU_USAGE)).ceil() as u64;
        let mut new_workers_cpu_set = self.set_new_cpu_set(answers, new_workers);

        let datetime = self.get_datetime_stat(answers);
        let res_dir = self.get_res_dir_stat(answers);
        let mut nic_script = NicScript::create(&datetime, &res_dir);

        if capture_mode == CaptureMode::AF_PACKET {
            suricata_tun::disable_irqbalance(&mut nic_script);
            self.module_disable_offloading(answers, &mut nic_script);
        }

        let shrink =
            self.module_set_rss(answers, new_workers_cpu_set.len() as u64, &mut nic_script);
        new_workers_cpu_set.truncate(new_workers_cpu_set.len() - shrink as usize);

        *self
            .questions
            .get_mut(&Keys::wrk_cpu_set)
            .expect("Unable to get wrk_cpu_set from intern table.") = Value::Array(
            new_workers_cpu_set
                .iter()
                .map(|a| Value::Number(Number::from(*a)))
                .collect(),
        );

        match capture_mode {
            CaptureMode::DPDK => {
                self.module_dpdk_tuning(answers, &mut nic_script);
                self.set_dpdk_threads();
                self.module_reserve_dpdk_hugepages(answers, &mut nic_script);
            }
            _ => {
                self.module_af_packet_tuning(answers, &mut nic_script);
                self.set_af_packet_threads();
                self.module_set_hard_irq(answers, &mut nic_script);
            }
        }

        Change::collect_changes(&self.questions)
    }
}

impl CpuAffinityModule {
    fn check_nic_warning_counter(&self, answers: &Vec<Answer<'_>>) {
        let interface = self.get_interface_stat(answers);
        let ethtool = self.get_ethtool_stat(answers);

        let mut output = Command::new("sh")
            .arg("-c")
            .arg(format!(
                "sudo {ethtool} -S {} | grep rx_crc_errors.nic: | awk '{{print $2}}'",
                interface
            ))
            .output()
            .expect("Failed to execute process");

        if output.status.success() {
            let rx_crc_errors_nic = String::from_utf8_lossy(&output.stdout)
                .trim()
                .parse::<u64>()
                .expect("Failed to parse rx_crc_errors.nic as u64.");
            if rx_crc_errors_nic > 0 {
                log::warn!("Packets with corrupted CRC: {rx_crc_errors_nic}, continue.")
            }
        }

        output = Command::new("sh")
            .arg("-c")
            .arg(format!(
                "sudo {ethtool} -S {} | grep rx_jabber.nic: | awk '{{print $2}}'",
                interface
            ))
            .output()
            .expect("Failed to execute process");

        if output.status.success() {
            let rx_jabber_nic = String::from_utf8_lossy(&output.stdout)
                .trim()
                .parse::<u64>()
                .expect("Failed to parse rx_jabber.nic as u64.");
            if rx_jabber_nic > 0 {
                log::warn!("Jabber packets: {rx_jabber_nic}, continue.")
            }
        }

        output = Command::new("sh")
            .arg("-c")
            .arg(format!(
                "sudo {ethtool} -S {} | grep rx_csum_bad.nic: | awk '{{print $2}}'",
                interface
            ))
            .output()
            .expect("Failed to execute process");

        if output.status.success() {
            let rx_csum_bad_nic = String::from_utf8_lossy(&output.stdout)
                .trim()
                .parse::<u64>()
                .expect("Failed to parse rx_csum_bad.nic as u64.");
            if rx_csum_bad_nic > 0 {
                log::warn!("Packets with bad checksum: {rx_csum_bad_nic}, continue.")
            }
        }

        output = Command::new("sh")
            .arg("-c")
            .arg(format!(
                "sudo {ethtool} -S {} | grep rx_length_errors.nic: | awk '{{print $2}}'",
                interface
            ))
            .output()
            .expect("Failed to execute process");

        if output.status.success() {
            let rx_length_errors_nic = String::from_utf8_lossy(&output.stdout)
                .trim()
                .parse::<u64>()
                .expect("Failed to parse rx_length_errors.nic as u64.");
            if rx_length_errors_nic > 0 {
                log::warn!("Packets with invalid length: {rx_length_errors_nic}, continue.")
            }
        }

        output = Command::new("sh")
            .arg("-c")
            .arg(format!(
                "sudo {ethtool} -S {} | grep rx_oversize.nic: | awk '{{print $2}}'",
                interface
            ))
            .output()
            .expect("Failed to execute process");

        if output.status.success() {
            let rx_oversize_nic = String::from_utf8_lossy(&output.stdout)
                .trim()
                .parse::<u64>()
                .expect("Failed to parse rx_oversize.nic as u64.");
            if rx_oversize_nic > 0 {
                log::warn!("Oversized packets: {rx_oversize_nic}, continue.")
            }
        }
    }

    fn analyze_average_packets_for_percent_cpu_usage(&self, answers: &Vec<Answer<'_>>) -> u64 {
        let decoder_packets = self.get_decoder_packets_stat(answers);
        let decoder_invalid = self.get_decoder_invalid_stat(answers);
        let cpu_usage = self.get_specific_cpu_usage(answers, "W");
        let mut average: f64 = 0.0;
        let mut record: u64 = 0;

        for (decoder_packets_per_thread, cpu_usage_per_thread, decoder_invalid_per_thread) in izip!(
            decoder_packets.iter(),
            cpu_usage.iter(),
            decoder_invalid.iter()
        ) {
            if self.debug {
                log::debug!(
                    "Decoder_packets_per_thread: {:?}, cpu_usage_per_thread: {:?}.",
                    decoder_packets_per_thread,
                    cpu_usage_per_thread
                );
            }
            let mut decoder_vec = decoder_packets_per_thread.value.clone();
            decoder_vec = self.clean_global_statistic(&decoder_vec);
            decoder_vec.drain(0..1);

            let mut decoder_in_vec = decoder_invalid_per_thread.value.clone();
            decoder_in_vec = self.clean_global_statistic(&decoder_in_vec);
            decoder_in_vec.drain(0..1);

            let mut cpu_usage_vec = cpu_usage_per_thread.cpu_usage.clone();
            cpu_usage_vec.drain(0..1);

            for (cpu_usage, decoder, decoder_in) in izip!(
                cpu_usage_vec.iter(),
                decoder_vec.iter(),
                decoder_in_vec.iter()
            ) {
                if self.debug {
                    log::debug!(
                        "Cpu_usage: {cpu_usage}, decoder: {decoder}, decoder_in: {decoder_in}."
                    );
                }
                // cpu usage up to 1.0 % is an idle core (e.g. before the workers start)
                if (*decoder + *decoder_in) > 0 && *cpu_usage > 1.0 {
                    let packets_per_percent_usage: f64 =
                        ((*decoder + *decoder_in) as f32 / *cpu_usage) as f64;
                    if self.debug {
                        log::debug!(
                            "Packets_per_percent_usage: {:?}.",
                            packets_per_percent_usage
                        );
                    }
                    record += 1;
                    average += (packets_per_percent_usage - average) / record as f64;
                }
            }
        }
        average as u64
    }

    fn clean_global_statistic(&self, vector: &Vec<u64>) -> Vec<u64> {
        let mut clean_vector = Vec::new();
        for i in 0..vector.len() {
            let current = vector.get(i).expect("Unable to get u64.");
            if i != 0 {
                let before = vector.get(i - 1).expect("Unable to get u64.");
                clean_vector.push(*current - *before);
            } else {
                clean_vector.push(*current);
            }
        }
        clean_vector
    }

    fn check_drop_rate(&self, answers: &Vec<Answer<'_>>) {
        let (packets_all, drops_all, drops_detail) = match self.get_capture_mode(answers) {
            CaptureMode::DPDK => {
                let capture_dpdk_ierrors_all = self.get_capture_dpdk_ierrors_all(answers);
                if capture_dpdk_ierrors_all > 0 {
                    log::warn!(
                        "NIC received {capture_dpdk_ierrors_all} incorrect packets (capture.dpdk.ierrors), not counted in the drop-rate."
                    );
                }
                let capture_dpdk_imissed_all = self.get_capture_dpdk_imissed_all(answers);
                let capture_dpdk_no_mbufs_all = self.get_capture_dpdk_no_mbufs_all(answers);
                (
                    self.get_capture_packets_all(answers) as f64,
                    (capture_dpdk_imissed_all + capture_dpdk_no_mbufs_all) as f64,
                    format!(
                        "capture.dpdk.imissed: {capture_dpdk_imissed_all}, capture.dpdk.no_mbufs: {capture_dpdk_no_mbufs_all}"
                    ),
                )
            }
            _ => {
                let capture_kernel_drops_all = self.get_capture_kernel_drops_all(answers);
                (
                    self.get_capture_kernel_packets_all(answers) as f64,
                    capture_kernel_drops_all as f64,
                    format!("capture.kernel_drops: {capture_kernel_drops_all}"),
                )
            }
        };
        if drops_all > 0.0 {
            let drop_rate = (drops_all / packets_all) * 100.0;
            if self.debug {
                log::debug!("Drop-rate: {drop_rate}, {drops_detail}.");
            }
            if drop_rate > 1.0 {
                panic!(
                    "Unable to configure Suricata, with the highest settings Suricata still drops more than 1.0 % : {drop_rate}, add more cpu cores."
                )
            }
        } else {
            if self.debug {
                log::debug!("Drop-rate: 0.");
            }
        }
    }

    fn check_kernel_queue_and_rx_descriptors(&self, answers: &Vec<Answer<'_>>) {
        let nic_dropped = self
            .get_nic_dropped(answers)
            .into_iter()
            .max()
            .expect("Unable to get nic_dropped maximum.") as f64;
        let nic_dropped_nic = self
            .get_nic_dropped_nic(answers)
            .into_iter()
            .max()
            .expect("Unable to get nic_dropped_nic maximum.") as f64;
        let capture_kernel_packets_all = self.get_capture_kernel_packets_all(answers) as f64;
        let capture_kernel_drops_drops_all = self.get_capture_kernel_drops_all(answers) as f64;
        if capture_kernel_drops_drops_all + nic_dropped + nic_dropped_nic > 0.0 {
            if self.debug {
                log::debug!(
                    "Capture_kernel_packets_all: {capture_kernel_packets_all}, capture_kernel_drops_drops_all: {capture_kernel_drops_drops_all}, nic_dropped: {nic_dropped}, nic_dropped_nic: {nic_dropped_nic}."
                );
            }
            let drop_rate = ((capture_kernel_drops_drops_all + nic_dropped + nic_dropped_nic)
                / capture_kernel_packets_all)
                * 100.0;
            if self.debug {
                log::debug!("Drop-rate: {}.", drop_rate);
            }

            log::warn!("Dropped NIC packets: {nic_dropped}, continue.")
        } else {
            if self.debug {
                log::debug!("Drop-rate: 0.");
            }
        }
    }

    fn analyze_all_capture_packets_for_decoding(&self, answers: &Vec<Answer<'_>>) -> u64 {
        let mut average_max_packets_per_thread: u64 = 0;
        let cleaned_capture_packets_vec: Vec<Vec<u64>> = match self.get_capture_mode(answers) {
            // capture.packets of the queue 0 worker already contains the port drops
            CaptureMode::DPDK => self
                .get_capture_packets_stat(answers)
                .iter()
                .map(|capture_packets_per_thread| {
                    self.clean_global_statistic(&capture_packets_per_thread.value)
                })
                .collect(),
            _ => {
                let capture_kernel_packets = self.get_capture_kernel_packets_stat(answers);
                let capture_kernel_drops = self.get_capture_kernel_drops_stat(answers);
                let nic_dropped_nic =
                    self.clean_global_statistic(&self.get_nic_dropped_nic(answers));
                let nic_dropped = self.clean_global_statistic(&self.get_nic_dropped(answers));

                capture_kernel_packets
                    .iter()
                    .zip(capture_kernel_drops.iter())
                    .map(|(capture_kernel_packets_per_thread, capture_kernel_drops_per_thread)| {
                        let packets_vec =
                            self.clean_global_statistic(&capture_kernel_packets_per_thread.value);
                        let drops_vec =
                            self.clean_global_statistic(&capture_kernel_drops_per_thread.value);
                        packets_vec
                            .iter()
                            .enumerate()
                            .map(|(i, packets)| {
                                let nic_dropped_nic_val = if i >= nic_dropped_nic.len() {
                                    nic_dropped_nic[nic_dropped.len() - 1]
                                } else {
                                    nic_dropped_nic[i]
                                };

                                let nic_dropped_val = if i >= nic_dropped.len() {
                                    nic_dropped_nic[nic_dropped.len() - 1]
                                } else {
                                    nic_dropped[i]
                                };

                                let drops = drops_vec.get(i).expect("Unable to get drops_vec.");
                                if self.debug {
                                    log::debug!(
                                        "Packets_vec[i]: {packets}, drops_vec[i]: {drops}, nic_dropped_nic_val: {nic_dropped_nic_val}, nic_dropped_val: {nic_dropped_val}."
                                    )
                                }
                                packets + drops + nic_dropped_nic_val
                            })
                            .collect()
                    })
                    .collect()
            }
        };
        let intervals = cleaned_capture_packets_vec
            .iter()
            .map(|packets_vec| packets_vec.len())
            .min()
            .expect("Unable to get capture packets of any worker.");

        for i in 0..intervals {
            let sum = cleaned_capture_packets_vec
                .iter()
                .map(|packets_vec| packets_vec[i])
                .sum::<u64>()
                / cleaned_capture_packets_vec.len() as u64;
            if sum > average_max_packets_per_thread {
                average_max_packets_per_thread = sum;
            }
        }

        let workers = self.get_workers(answers);

        if self.debug {
            log::debug!(
                "Cleaned_capture_packets_vec.len: {}, workers: {}.",
                cleaned_capture_packets_vec.len(),
                workers
            );
            log::debug!(
                "Average_max_packets_per_thread: {:?}.",
                average_max_packets_per_thread
            );
        }
        (average_max_packets_per_thread as f64 * workers * CPU_MULTIPLIER) as u64
    }

    fn check_rss_balancing(&self, answers: &Vec<Answer<'_>>) {
        let capture_packets = match self.get_capture_mode(answers) {
            CaptureMode::DPDK => self.get_capture_packets_stat(answers),
            _ => self.get_capture_kernel_packets_stat(answers),
        };

        let values: Vec<f64> = capture_packets
            .iter()
            .filter_map(|c| c.value.last().copied())
            .map(|v| v as f64)
            .collect();
        let mean = values.iter().sum::<f64>() / values.len() as f64;

        let variance = values.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / values.len() as f64;

        let deviation = variance.sqrt();

        let cv = deviation / mean;
        if cv > 0.5 {
            log::info!("Variation coefficient: {cv} signs bad load balancing.")
        }

        if self.debug {
            log::debug!("Mean: {mean}, variance: {variance}, deviation: {deviation}.")
        }
    }

    fn get_interface_stat<'a>(&self, answers: &Vec<Answer<'a>>) -> &'a str {
        answers
            .iter()
            .find(|h| h.key == &Keys::interface)
            .and_then(|h| h.value.as_str())
            .expect("Interface cannot be found.")
    }

    fn get_capture_mode(&self, answers: &Vec<Answer<'_>>) -> CaptureMode {
        let capture_mode = answers
            .iter()
            .find(|h| h.key == &Keys::capture_mode)
            .and_then(|h| h.value.as_str());

        match capture_mode {
            Some("dpdk") => CaptureMode::DPDK,
            Some("af_packet") => CaptureMode::AF_PACKET,
            Some("pcap") => CaptureMode::PCAP,
            _ => panic!("Capture mode cannot be found."),
        }
    }

    fn get_dpdk_interface_mtu_stat(&self, answers: &Vec<Answer<'_>>) -> u64 {
        answers
            .iter()
            .find(|h| h.key == &Keys::dpdk_interface_mtu)
            .and_then(|h| h.value.as_u64())
            .expect("DPDK interface mtu cannot be found.")
    }

    fn get_dpdk_hugepages_bin_stat<'a>(&self, answers: &Vec<Answer<'a>>) -> &'a str {
        answers
            .iter()
            .find(|h| h.key == &Keys::dpdk_hugepages_bin)
            .and_then(|h| h.value.as_str())
            .expect("Path to dpdk-hugepages cannot be found.")
    }

    fn get_dpdk_hugepages_reset_stat(&self, answers: &Vec<Answer<'_>>) -> bool {
        answers
            .iter()
            .find(|h| h.key == &Keys::dpdk_hugepages_reset)
            .and_then(|h| h.value.as_bool())
            .expect("DPDK hugepages reset cannot be found.")
    }

    fn get_dpdk_testpmd_bin_stat<'a>(&self, answers: &Vec<Answer<'a>>) -> &'a str {
        answers
            .iter()
            .find(|h| h.key == &Keys::dpdk_testpmd_bin)
            .and_then(|h| h.value.as_str())
            .expect("Path to dpdk-testpmd cannot be found.")
    }

    fn get_ethtool_stat<'a>(&self, answers: &Vec<Answer<'a>>) -> &'a str {
        answers
            .iter()
            .find(|h| h.key == &Keys::ethtool)
            .and_then(|h| h.value.as_str())
            .expect("Ethtool cannot be found.")
    }

    fn get_ip_stat<'a>(&self, answers: &Vec<Answer<'a>>) -> &'a str {
        answers
            .iter()
            .find(|h| h.key == &Keys::ip)
            .and_then(|h| h.value.as_str())
            .expect("Ip cannot be found.")
    }

    fn get_res_dir_stat(&self, answers: &Vec<Answer<'_>>) -> PathBuf {
        answers
            .iter()
            .find(|h| h.key == &Keys::res_dir)
            .and_then(|h| h.value.as_str())
            .map(PathBuf::from)
            .expect("Directory with configuration results cannot be found.")
    }

    fn get_datetime_stat(&self, answers: &Vec<Answer<'_>>) -> DateTime<Utc> {
        answers
            .iter()
            .find(|h| h.key == &Keys::datetime)
            .and_then(|h| h.value.as_str())
            .and_then(|v| DateTime::parse_from_rfc3339(v).ok())
            .map(|dt| dt.with_timezone(&Utc))
            .expect("Unable to get datetime.")
    }

    fn get_capture_kernel_drops_stat(&self, answers: &Vec<Answer<'_>>) -> Vec<CpuThread> {
        answers
            .iter()
            .find(|h| h.key == &Keys::capture_kernel_drops)
            .expect("Capture kernel drops cannot be found.")
            .value
            .as_array()
            .expect("Unable to get capture_kernel_drops as array.")
            .iter()
            .map(|v| {
                let obj = v.as_object().expect("Expected object.");
                let name = obj
                    .get("name")
                    .expect("Expected name in CpuThread structure.")
                    .as_str()
                    .expect("Unable to transform cpu name to str.")
                    .to_string();
                let value: Vec<u64> = obj
                    .get("value")
                    .and_then(|v| v.as_array())
                    .expect("Expected value in CpuThread structure.")
                    .iter()
                    .map(|num| num.as_u64().expect("Unable to transform cpu value to u64."))
                    .collect();
                CpuThread { name, value }
            })
            .collect()
    }

    fn get_capture_kernel_packets_stat(&self, answers: &Vec<Answer<'_>>) -> Vec<CpuThread> {
        answers
            .iter()
            .find(|h| h.key == &Keys::capture_kernel_packets)
            .expect("Capture kernel packets cannot be found.")
            .value
            .as_array()
            .expect("Unable to get capture_kernel_drops as array.")
            .iter()
            .map(|v| {
                let obj = v.as_object().expect("Expected object.");
                let name = obj
                    .get("name")
                    .expect("Expected name in CpuThread structure.")
                    .as_str()
                    .expect("Unable to transform cpu name to str.")
                    .to_string();
                let value: Vec<u64> = obj
                    .get("value")
                    .and_then(|v| v.as_array())
                    .expect("Expected value in CpuThread structure.")
                    .iter()
                    .map(|num| num.as_u64().expect("Unable to transform cpu value to u64."))
                    .collect();
                CpuThread { name, value }
            })
            .collect()
    }

    fn get_capture_errors_stat(&self, answers: &Vec<Answer<'_>>) -> Vec<CpuThread> {
        answers
            .iter()
            .find(|h| h.key == &Keys::capture_errors)
            .expect("Capture errors cannot be found.")
            .value
            .as_array()
            .expect("Unable to get capture_kernel_drops as array.")
            .iter()
            .map(|v| {
                let obj = v.as_object().expect("Expected object.");
                let name = obj
                    .get("name")
                    .expect("Expected name in CpuThread structure.")
                    .as_str()
                    .expect("Unable to transform cpu name to str.")
                    .to_string();
                let value: Vec<u64> = obj
                    .get("value")
                    .and_then(|v| v.as_array())
                    .expect("Expected value in CpuThread structure.")
                    .iter()
                    .map(|num| num.as_u64().expect("Unable to transform cpu value to u64."))
                    .collect();
                CpuThread { name, value }
            })
            .collect()
    }

    fn get_capture_packets_stat(&self, answers: &Vec<Answer<'_>>) -> Vec<CpuThread> {
        answers
            .iter()
            .find(|h| h.key == &Keys::capture_packets)
            .expect("Capture packets cannot be found.")
            .value
            .as_array()
            .expect("Unable to get capture_packets as array.")
            .iter()
            .map(|v| {
                let obj = v.as_object().expect("Expected object.");
                let name = obj
                    .get("name")
                    .expect("Expected name in CpuThread structure.")
                    .as_str()
                    .expect("Unable to transform cpu name to str.")
                    .to_string();
                let value: Vec<u64> = obj
                    .get("value")
                    .and_then(|v| v.as_array())
                    .expect("Expected value in CpuThread structure.")
                    .iter()
                    .map(|num| num.as_u64().expect("Unable to transform cpu value to u64."))
                    .collect();
                CpuThread { name, value }
            })
            .collect()
    }

    fn get_capture_dpdk_imissed_stat(&self, answers: &Vec<Answer<'_>>) -> Vec<CpuThread> {
        answers
            .iter()
            .find(|h| h.key == &Keys::capture_dpdk_imissed)
            .expect("Capture dpdk imissed cannot be found.")
            .value
            .as_array()
            .expect("Unable to get capture_dpdk_imissed as array.")
            .iter()
            .map(|v| {
                let obj = v.as_object().expect("Expected object.");
                let name = obj
                    .get("name")
                    .expect("Expected name in CpuThread structure.")
                    .as_str()
                    .expect("Unable to transform cpu name to str.")
                    .to_string();
                let value: Vec<u64> = obj
                    .get("value")
                    .and_then(|v| v.as_array())
                    .expect("Expected value in CpuThread structure.")
                    .iter()
                    .map(|num| num.as_u64().expect("Unable to transform cpu value to u64."))
                    .collect();
                CpuThread { name, value }
            })
            .collect()
    }

    fn get_capture_dpdk_no_mbufs_stat(&self, answers: &Vec<Answer<'_>>) -> Vec<CpuThread> {
        answers
            .iter()
            .find(|h| h.key == &Keys::capture_dpdk_no_mbufs)
            .expect("Capture dpdk no_mbufs cannot be found.")
            .value
            .as_array()
            .expect("Unable to get capture_dpdk_no_mbufs as array.")
            .iter()
            .map(|v| {
                let obj = v.as_object().expect("Expected object.");
                let name = obj
                    .get("name")
                    .expect("Expected name in CpuThread structure.")
                    .as_str()
                    .expect("Unable to transform cpu name to str.")
                    .to_string();
                let value: Vec<u64> = obj
                    .get("value")
                    .and_then(|v| v.as_array())
                    .expect("Expected value in CpuThread structure.")
                    .iter()
                    .map(|num| num.as_u64().expect("Unable to transform cpu value to u64."))
                    .collect();
                CpuThread { name, value }
            })
            .collect()
    }

    fn get_capture_dpdk_ierrors_stat(&self, answers: &Vec<Answer<'_>>) -> Vec<CpuThread> {
        answers
            .iter()
            .find(|h| h.key == &Keys::capture_dpdk_ierrors)
            .expect("Capture dpdk ierrors cannot be found.")
            .value
            .as_array()
            .expect("Unable to get capture_dpdk_ierrors as array.")
            .iter()
            .map(|v| {
                let obj = v.as_object().expect("Expected object.");
                let name = obj
                    .get("name")
                    .expect("Expected name in CpuThread structure.")
                    .as_str()
                    .expect("Unable to transform cpu name to str.")
                    .to_string();
                let value: Vec<u64> = obj
                    .get("value")
                    .and_then(|v| v.as_array())
                    .expect("Expected value in CpuThread structure.")
                    .iter()
                    .map(|num| num.as_u64().expect("Unable to transform cpu value to u64."))
                    .collect();
                CpuThread { name, value }
            })
            .collect()
    }

    fn get_decoder_packets_stat(&self, answers: &Vec<Answer<'_>>) -> Vec<CpuThread> {
        answers
            .iter()
            .find(|h| h.key == &Keys::decoder_pkts)
            .expect("Decoder packets cannot be found.")
            .value
            .as_array()
            .expect("Unable to get capture_kernel_drops as array.")
            .iter()
            .map(|v| {
                let obj = v.as_object().expect("Expected object.");
                let name = obj
                    .get("name")
                    .expect("Expected name in CpuThread structure.")
                    .as_str()
                    .expect("Unable to transform cpu name to str.")
                    .to_string();
                let value: Vec<u64> = obj
                    .get("value")
                    .and_then(|v| v.as_array())
                    .expect("Expected value in CpuThread structure.")
                    .iter()
                    .map(|num| num.as_u64().expect("Unable to transform cpu value to u64."))
                    .collect();
                CpuThread { name, value }
            })
            .collect()
    }

    fn get_decoder_invalid_stat(&self, answers: &Vec<Answer<'_>>) -> Vec<CpuThread> {
        answers
            .iter()
            .find(|h| h.key == &Keys::decoder_invalid)
            .expect("Decoder invalid cannot be found.")
            .value
            .as_array()
            .expect("Unable to get capture_kernel_drops as array.")
            .iter()
            .map(|v| {
                let obj = v.as_object().expect("Expected object.");
                let name = obj
                    .get("name")
                    .expect("Expected name in CpuThread structure.")
                    .as_str()
                    .expect("Unable to transform cpu name to str.")
                    .to_string();
                let value: Vec<u64> = obj
                    .get("value")
                    .and_then(|v| v.as_array())
                    .expect("Expected value in CpuThread structure.")
                    .iter()
                    .map(|num| num.as_u64().expect("Unable to transform cpu value to u64."))
                    .collect();
                CpuThread { name, value }
            })
            .collect()
    }

    fn get_nic_dropped_nic(&self, answers: &Vec<Answer<'_>>) -> Vec<u64> {
        answers
            .iter()
            .find(|h| h.key == &Keys::ethtool_stat)
            .expect("Ethtool stat cannot be found.")
            .value
            .as_array()
            .expect("Unable to get ethtool_stat as array.")
            .iter()
            .find(|obj| obj.get("name").and_then(|n| n.as_str()) == Some("rx_dropped_nic"))
            .expect("Rx_dropped_nic not found.")
            .get("value")
            .and_then(|v| v.as_array())
            .expect("Value is not array.")
            .iter()
            .map(|n| n.as_u64().expect("Not a number."))
            .collect()
    }

    fn get_nic_dropped(&self, answers: &Vec<Answer<'_>>) -> Vec<u64> {
        answers
            .iter()
            .find(|h| h.key == &Keys::ethtool_stat)
            .expect("Ethtool stat cannot be found.")
            .value
            .as_array()
            .expect("Unable to get ethtool_stat as array.")
            .iter()
            .find(|obj| obj.get("name").and_then(|n| n.as_str()) == Some("rx_dropped"))
            .expect("Rx_dropped_nic not found.")
            .get("value")
            .and_then(|v| v.as_array())
            .expect("Value is not array.")
            .iter()
            .map(|n| n.as_u64().expect("Not a number."))
            .collect()
    }

    fn get_capture_kernel_packets_all(&self, answers: &Vec<Answer<'_>>) -> u64 {
        self.get_capture_kernel_packets_stat(answers)
            .iter()
            .map(|a| a.value.last().expect("Expected element."))
            .sum::<u64>()
    }

    fn get_capture_kernel_drops_all(&self, answers: &Vec<Answer<'_>>) -> u64 {
        self.get_capture_kernel_drops_stat(answers)
            .iter()
            .map(|a| a.value.last().expect("Expected element."))
            .sum::<u64>()
    }

    fn get_capture_packets_all(&self, answers: &Vec<Answer<'_>>) -> u64 {
        self.get_capture_packets_stat(answers)
            .iter()
            .map(|a| a.value.last().expect("Expected element."))
            .sum::<u64>()
    }

    fn get_capture_dpdk_imissed_all(&self, answers: &Vec<Answer<'_>>) -> u64 {
        self.get_capture_dpdk_imissed_stat(answers)
            .iter()
            .map(|a| a.value.last().expect("Expected element."))
            .sum::<u64>()
    }

    fn get_capture_dpdk_no_mbufs_all(&self, answers: &Vec<Answer<'_>>) -> u64 {
        self.get_capture_dpdk_no_mbufs_stat(answers)
            .iter()
            .map(|a| a.value.last().expect("Expected element."))
            .sum::<u64>()
    }

    fn get_capture_dpdk_ierrors_all(&self, answers: &Vec<Answer<'_>>) -> u64 {
        self.get_capture_dpdk_ierrors_stat(answers)
            .iter()
            .map(|a| a.value.last().expect("Expected element."))
            .sum::<u64>()
    }

    fn get_wrk_cpu_set(&self) -> Vec<u64> {
        self.questions
            .get(&Keys::wrk_cpu_set)
            .expect("Unable to get wrk_cpu_set.")
            .as_array()
            .expect("wrk_cpu_set is not an array")
            .iter()
            .map(|a| a.as_u64().expect("Expected u64 value"))
            .collect()
    }

    fn get_max_cpu_usage_vec(&self, answers: &Vec<Answer<'_>>) -> Vec<u64> {
        let value = answers
            .iter()
            .find(|h| h.key == &Keys::max_cpu_usage_vec)
            .expect("Max cpu usage vector cannot be found.")
            .value;

        let seq = value
            .as_array()
            .expect("Unable to get max_cpu_usage_vec as array.");

        let mut cpus: Vec<u64> = Vec::new();
        let mut seen = HashSet::new();

        for item in seq {
            let s = match item {
                Value::Number(n) => n.to_string(),
                Value::String(s) => s.clone(),
                u => panic!("Invalid CPU {:?}.", u),
            };
            yaml::insert_cpu(&s, &mut seen, &mut cpus)
                .expect("Unable to parse max_cpu_usage_vec as u64 vector.");
        }

        if self.debug {
            log::debug!("Max_cpu_usage_vec: {:?}.", cpus);
        }

        cpus
    }

    pub fn set_new_cpu_set(&self, answers: &Vec<Answer<'_>>, mut new_workers: u64) -> Vec<u64> {
        let max_cpu_usage_vec = self.get_max_cpu_usage_vec(answers);

        if self.debug {
            log::debug!("New_workers: {new_workers}.");
        }

        if new_workers > max_cpu_usage_vec.len() as u64 {
            panic!("Unable to configure Suricata, not enough cpu cores for workers.")
        }

        if new_workers < 3 {
            new_workers = 4; // default is 4
        }

        let mut new_wrk_cpu_set = Vec::new();
        let numa_node = self.get_interface_numa_node(answers);
        if numa_node == -1 {
            new_wrk_cpu_set = max_cpu_usage_vec[..new_workers as usize].to_vec();
        } else {
            let mut cpu_counter = 0;
            let numa_cpus = self.get_numa_node_with_cpus(numa_node);
            for cpu in &max_cpu_usage_vec {
                if cpu_counter == new_workers {
                    break;
                }
                if numa_cpus.contains(cpu) {
                    new_wrk_cpu_set.push(*cpu);
                    cpu_counter += 1;
                }
            }

            for cpu in &max_cpu_usage_vec {
                if cpu_counter == new_workers {
                    break;
                }
                if !numa_cpus.contains(cpu) {
                    new_wrk_cpu_set.push(*cpu);
                    cpu_counter += 1;
                }
            }
        }
        new_wrk_cpu_set
    }

    fn set_af_packet_threads(&mut self) {
        let wrk_cpu_set_len = self.get_wrk_cpu_set().len() as u64;
        *self
            .questions
            .get_mut(&Keys::af_packet_interface_threads)
            .expect("Unable to get af_packet_interface_threads") =
            Value::Number(wrk_cpu_set_len.into());
    }

    fn set_dpdk_threads(&mut self) {
        let wrk_cpu_set_len = self.get_wrk_cpu_set().len() as u64;
        *self
            .questions
            .get_mut(&Keys::dpdk_interface_threads)
            .expect("Unable to get dpdk_interface_threads") = Value::Number(wrk_cpu_set_len.into());
    }

    fn get_interface_numa_node(&self, answers: &Vec<Answer<'_>>) -> i8 {
        let interface = self.get_interface_stat(answers);
        let capture_mode = self.get_capture_mode(answers);

        let numa_node = suricata_tun::get_numa_node(interface, &capture_mode);

        if numa_node == -1 {
            log::warn!("Interface not bounded to NUMA node.");
        }
        numa_node
    }

    fn get_numa_node_with_cpus(&self, numa_node: i8) -> Vec<u64> {
        let numa_node_cpus =
            fs::read_to_string(format!("/sys/devices/system/node/node{numa_node}/cpulist"))
                .expect("Failed to read file.");
        numa_node_cpus
            .trim()
            .split(',')
            .flat_map(|x| yaml::expand_cpu_range(x).expect("Unable to parse NUMA node cpulist."))
            .collect()
    }

    fn module_af_packet_tuning(&self, answers: &Vec<Answer<'_>>, nic_script: &mut NicScript) {
        let interface = self.get_interface_stat(answers);
        let ethtool = self.get_ethtool_stat(answers);
        let ip = self.get_ip_stat(answers);
        let wrk_cpu_set_len = self.get_wrk_cpu_set().len() as u64;
        suricata_tun::af_packet_tuning(interface, wrk_cpu_set_len, ethtool, ip, nic_script);
    }

    fn module_set_rss(
        &self,
        answers: &Vec<Answer<'_>>,
        threads: u64,
        nic_script: &mut NicScript,
    ) -> u64 {
        let interface = match self.get_capture_mode(answers) {
            CaptureMode::DPDK => suricata_tun::get_mlx5_netdev(self.get_interface_stat(answers)),
            _ => self.get_interface_stat(answers).to_string(),
        };
        let ethtool = self.get_ethtool_stat(answers);
        suricata_tun::set_rss(&interface, threads, ethtool, nic_script)
    }

    fn module_reserve_dpdk_hugepages(&self, answers: &Vec<Answer<'_>>, nic_script: &mut NicScript) {
        let interface = self.get_interface_stat(answers);
        // rx-descriptors is set to auto
        let rx_descriptors = suricata_tun::get_dpdk_auto_rx_descriptors(
            self.get_dpdk_testpmd_bin_stat(answers),
            interface,
        )
        .expect("Unable to get the auto RX descriptors.");
        suricata_tun::reserve_dpdk_hugepages(
            interface,
            self.get_wrk_cpu_set().len() as u64,
            rx_descriptors,
            self.get_dpdk_interface_mtu_stat(answers),
            self.get_dpdk_hugepages_bin_stat(answers),
            self.get_dpdk_hugepages_reset_stat(answers),
            nic_script,
        )
        .expect("Unable to reserve DPDK hugepages.");
    }

    fn module_dpdk_tuning(&self, answers: &Vec<Answer<'_>>, nic_script: &mut NicScript) {
        let netdev = suricata_tun::get_mlx5_netdev(self.get_interface_stat(answers));
        let ethtool = self.get_ethtool_stat(answers);
        suricata_tun::dpdk_tuning(&netdev, ethtool, nic_script);
    }

    fn module_set_hard_irq(&self, answers: &Vec<Answer<'_>>, nic_script: &mut NicScript) {
        let interface = self.get_interface_stat(answers);
        let wrk_cpu_set = self.get_wrk_cpu_set();
        suricata_tun::set_hard_irq(interface, &wrk_cpu_set, nic_script);
    }

    fn module_disable_offloading(&self, answers: &Vec<Answer<'_>>, nic_script: &mut NicScript) {
        let interface = self.get_interface_stat(answers);
        let ethtool = self.get_ethtool_stat(answers);
        suricata_tun::disable_offloading(interface, ethtool, nic_script);
    }
}
