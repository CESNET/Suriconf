/*
Author(s): Eliška Červinková <eliska.cervinkova@cesnet.cz>
Copyright: (C) 2026 CESNET, z.s.p.o.
SPDX-License-Identifier: BSD-3-Clause

This file provides a parameter interface.
*/

use crate::structures::{Analysis, CaptureMode, Mode, Modules};
use clap::{Parser, Subcommand};
use std::path::PathBuf;

/// Suriconf - Configuration Assistant for Suricata
#[derive(Parser, Debug)]
#[command(
    version,
    about = concat!("Suriconf ", env!("CARGO_PKG_VERSION"), "\nConfiguration assistant for Suricata")
)]
pub struct Args {
    /// Specify Suricata configuration file
    #[clap(short = 's', long = "sconf")]
    pub suricata_config: Option<PathBuf>,

    /// Specify Suriconf configuration file (default: ./suriconf.yaml)
    #[clap(short = 'c', long = "conf", default_value = "suriconf.yaml")]
    pub suriconf_config: PathBuf,

    /// Change path to configuration results
    #[clap(short = 'r', long)]
    pub path_to_results: Option<PathBuf>,

    /// Specify Suriconf configuration mode
    #[clap(short = 'm', long, value_enum)]
    pub mode: Option<Mode>,

    /// Select modules with which Suriconf will run
    #[clap(short='M', long, value_enum, value_delimiter = ' ', num_args = 1..)]
    pub modules: Option<Vec<Modules>>,

    #[command(subcommand)]
    pub cmd: Option<Commands>,

    /// Increase verbosity: default warn, -v info, -vv debug, -vvv trace and keep Suricata logging
    #[clap(short='v', long, action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// Run Suricata with tmalloc (yes/no)
    #[clap(short = 't', long, value_parser = clap::builder::BoolishValueParser::new())]
    pub tmalloc: Option<bool>,

    /// Path to the tmalloc library
    #[clap(short = 'T', long)]
    pub tmalloc_path: Option<PathBuf>,

    /// Suricata cmdline options
    #[clap(short='o', long, value_delimiter = ' ', num_args = 1..)]
    pub options: Vec<String>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Change defaults for Suricata
    Suricata {
        /// Change path to bin
        #[clap(short = 'b', long)]
        path_to_bin: Option<PathBuf>,

        /// Ethtool path to bin
        #[clap(short = 'e', long)]
        ethtool_bin: Option<PathBuf>,

        /// IP path to bin
        #[clap(short = 'p', long)]
        ip_bin: Option<PathBuf>,

        /// dpdk-hugepages path to bin
        #[clap(short = 'd', long)]
        dpdk_hugepages_bin: Option<PathBuf>,

        /// dpdk-testpmd path to bin
        #[clap(short = 'D', long)]
        dpdk_testpmd_bin: Option<PathBuf>,

        /// Testing: clear all hugepages (all sizes, also of other applications) and remount hugetlbfs before the DPDK reservation
        #[clap(short = 'r', long)]
        dpdk_hugepages_reset: bool,

        /// Change path to logs
        #[clap(short = 'l', long)]
        path_to_logs: Option<PathBuf>,

        /// Change path to Unix Socket
        #[clap(short = 's', long)]
        path_to_socket: Option<PathBuf>,

        /// Change the time of Suricata preconfiguration run (in seconds)
        #[clap(short = 't', long = "time")]
        preconf_time: Option<u64>,

        /// Specify Suriconf analysis
        #[clap(short = 'a', long)]
        analysis: Option<Analysis>,
    },

    /// Change variable section in Suriconf configuration file
    Var {
        /// Change interface
        #[clap(short, long)]
        interface: Option<String>,

        /// Change capture mode
        #[clap(short, long, value_enum)]
        capture_mode: Option<CaptureMode>,

        /// Pcap file or directory to read in the pcap capture mode
        #[clap(short, long)]
        pcap_file: Option<PathBuf>,

        /// Change max memory usage
        #[clap(short = 'm', long = "memory")]
        max_memory_usage: Option<u64>,

        /// Change max cpu usage
        #[clap(short='C', long="cpu", value_delimiter = ' ', num_args = 1..)]
        max_cpu_usage_vec: Option<Vec<String>>,
    },

    /// Generate Suriconf configuration file
    Init {
        /// Output path (default: ./suriconf.yaml)
        #[arg(short, long, default_value = "./suriconf.yaml")]
        output: PathBuf,

        /// Overwrite existing file
        #[arg(short, long)]
        force: bool,
    },
}
