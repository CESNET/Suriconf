# Suriconf: configuration assistant for Suricata

[![License](https://img.shields.io/badge/license-BSD-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.88+-orange.svg)](https://rustup.rs/)
[![Bachelor's Thesis](https://img.shields.io/badge/thesis-completed-success)](https://www.vut.cz/studenti/zav-prace/detail/170986)

Suriconf is an automated configuration assistant for [Suricata](https://github.com/OISF/suricata). It analyzes network traffic and system resources to optimize Suricata's configuration through a modular approach. Each module uses mathematical methods and performance metrics to configure specific Suricata components. In testing, Suriconf v1.0.0-dev successfully configured Suricata in 80.8% of test cases using the [Emerging Threats rules](https://community.emergingthreats.net/). The traffic was simulated by [TRex](https://trex-tgn.cisco.com/) from a modified traffic profile built from real captured traffic. In tests on real-time traffic with the same rules, Suriconf v1.1.0-dev.2 reached 90.91%.

## Contents

---
  - [Prerequisites](#prerequisites)
    - [Rust toolchain](#rust-toolchain)
    - [Required binaries](#required-binaries)
    - [System](#system)
    - [Suricata configuration file](#suricata-configuration-file)
  - [Configuration](#configuration)
    - [Configuration overview](#configuration-overview)
    - [Modules](#modules)
    - [Variables](#variables)
    - [Pcap capture mode](#pcap-capture-mode)
    - [DPDK capture mode](#dpdk-capture-mode)
  - [Usage](#usage)
  - [Output](#output)
---

## Prerequisites

### Rust toolchain
1. Install Rustup from [rustup.rs](https://rustup.rs/).
2. Verify your Rust version: `rustc --version`.

> [!WARNING]
> Minimum required version of rustc is 1.88 or higher.

### Required binaries

The following tools must be installed, and their paths must be accessible and specified in the configuration file.

| Tool | Version | Needed |
|------|---------|--------|
| Suricata | 9.0.0-dev (746bb48 2026-09-27), https://github.com/KEIAHNY/suricata/tree/ippair-host-defrag-reassembly-counters-feature-8438-v1  | always |
| ethtool | 5.13 | `cpu_affinity` module |
| ip | iproute2-6.8.0, libbpf 0.5.0 | `cpu_affinity` module with `af_packet` |
| dpdk-hugepages.py | from the DPDK installation Suricata is built with | `cpu_affinity` module with `dpdk` |
| dpdk-testpmd | from the DPDK installation Suricata is built with | `cpu_affinity` module with `dpdk` |

### System 

#### NUMA node of the network interface

It is highly recommended that the network interface is attached to a specific NUMA node. Suriconf then places the Suricata worker threads on the CPUs of that node. The node is determined by the PCIe slot of the NIC and cannot be changed in software.

Check the NUMA node of the interface:

```bash
cat /sys/class/net/eth0/device/numa_node
# dpdk capture mode, PCI address of the interface
cat /sys/bus/pci/devices/0000:5e:00.1/numa_node
```

A value of 0, 1, ... is the NUMA node number. -1 means the system reports no NUMA node for the interface (for example on a single-node machine or with a virtual NIC). Suriconf then ignores NUMA when assigning CPUs and logs a warning.

### Suricata configuration file

> [!WARNING]
> Consider stream and reassembly memcap in Suricata configuration file. (host and IPpair memcap).

Configure these with high values first. Suriconf will automatically reduce them if needed. This is necessary because Suriconf v1.1.0-dev.3 currently lacks dynamic memory reallocation between these pools. Once allocated, memory assigned to one memcap cannot be reassigned to another at runtime.

## Configuration

### Configuration overview

The entire configuration is defined in a YAML file, typically named `suriconf.yaml`.

| Parameter | Description                                                                                                                                                                                                                                      |
|-----------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `suri-configuration` | Path to the default Suricata configuration file.                                                                                                                                                                                      |
| `suricata-bin`, `ethtool-bin`, `ip-bin`, `dpdk-hugepages-bin`, `dpdk-testpmd-bin` | Paths to the required binaries, see [Required binaries](#required-binaries). A binary that is not needed for the chosen modules and capture mode can be left out. |
| `log-dir` | Directory for Suricata logs (requires read/write permissions).                                                                                                                                                                                   |
| `res-dir` | Directory for configuration results: `suricata_result.yaml`, `nic_setup.sh` (must already exist, requires read/write permissions).                                                                                                               |
| `socket` | Path to Suricata socket.                                                                                                                                                                                         |
| `preconf-time` | Duration of the Suricata preconfiguration run.                                                                                                                                                                                              |
| `analysis` | Analysis type: `dynamic` (multiple Suricata runs) or `static` (single Suricata run).                                                                                                                                                            |
| `tmalloc` | Run Suricata with the tcmalloc library preloaded (`LD_PRELOAD`): `enabled` (`true` / `false`) and `path` to the library. The library must be installed first, see [tcmalloc](https://docs.suricata.io/en/latest/performance/tcmalloc.html). |
| `mode` | Output mode: `suggestion` (recommendations only) or `modify` (writes changes to Suricata configuration file). Modify mode with `yaml_change`: `ask` (user confirms each change) or `force` (all detected changes are applied automatically).    | 

> [!WARNING]
> - Flow threads module requires minimum 6 minutes (`preconf-time`).
> - Version 1.1.0-dev.3 supports only `static` analysis.
> - Version 1.1.0-dev.3 supports only `modify` mode with `yaml_change: force`.


### Modules

The `modules` section defines all available modules. For a detailed description of each module, see [MODULES.md](MODULES.md). Each module can be enabled or disabled using the `enabled` parameter (`true` / `false`).

> [!NOTE]
> For disabled modules, Suriconf falls back to the default settings in the Suricata configuration file. Make sure those sections are valid and won't become a performance bottleneck.

> [!WARNING]
> Using the `cpu_affinity` module, Suriconf supports only a single interface.

> [!NOTE]
> The `hyperscan_rules` module needs Suricata built with Hyperscan support (check `Hyperscan support` in `suricata --build-info`) and an Intel x86 based CPU. For ARM processors, use [vectorscan](https://github.com/VectorCamp/vectorscan) instead. The module does not use the preconfiguration run, it tunes the Hyperscan settings in the Suricata configuration file before it.

### Variables

The `variables` section defines runtime and hardware settings.

| Setting              | Description                                            |
|----------------------|--------------------------------------------------------|
| `interface`          | Network interface used by Suricata. PCI address of the NIC port in the `dpdk` mode, e.g. `0000:5e:00.1`. |
| `capture_mode`       | `af_packet`, `dpdk` or `pcap`.                         |
| `pcap_file`          | Pcap file or directory to read (`pcap` mode only).     |
| `max_memory_usage`   | Maximum memory usage limit for Suricata configuration. |
| `max_cpu_usage_vec`  | Logical cores for Suricata configuration.              |

`max_cpu_usage_vec` accepts single cores, ranges and the `all` keyword (every online logical core), for example `[0, 2-4]` or `[all]`. Duplicates are ignored and the order is kept, so `[4, all]` puts core 4 first.

**CPU allocation**
- **Management threads** (when `flow_threads` module enabled): taken from `max_cpu_usage_vec` vector.
- **Worker threads** (when `cpu_affinity` module enabled): assigned from remaining cores, limited by RX RSS queue count (fewer queues = fewer cores used).

### Pcap capture mode

With `capture_mode: pcap`, Suriconf reads `pcap_file` instead of live traffic. The file or directory must exist.

- Suricata uses exactly one worker thread, and it stops when the pcap is read. `preconf-time` is not used.
- Only the `flow`, `memory_usage` and `hyperscan_rules` modules are supported. Suriconf stops with an error if `flow_threads` or `cpu_affinity` is enabled.
- `max_cpu_usage_vec` is not used. An invalid or missing value only logs a warning.

### DPDK capture mode

With `capture_mode: dpdk`, Suricata reads packets from the NIC through DPDK. Suriconf configures the DPDK section, the NIC and hugepages only with the `cpu_affinity` module. With the module disabled, set up the DPDK section of the Suricata configuration file and the hugepages yourself, see [DPDK in Suricata](https://docs.suricata.io/en/latest/capture-hardware/dpdk.html) and [Suricata configuration file](https://docs.suricata.io/en/latest/configuration/suricata-yaml.html).

> [!WARNING]
> Version 1.1.0-dev.3 supports DPDK only on NVIDIA/Mellanox NICs with the `mlx5_core` driver (bifurcated driver, the port keeps its kernel network interface).

> [!CAUTION]
> For testing, `suriconf suricata --dpdk-hugepages-reset` also runs `--clear` and `--unmount`. It frees the hugepages of all sizes and unmounts hugetlbfs, also for other applications.

## Usage

Isolate CPU cores specified in the `max_cpu_usage_vec` vector to prevent interference from other processes.

Isolate cores 2-4 using `grubby`:

```bash
sudo grubby --update-kernel=ALL --args="isolcpus=2-4" && sudo reboot
```

## Crates.io

Install Suriconf: 

```bash
cargo install suriconf@1.1.0-dev.3 
```

To display available options, execute:

```bash
suriconf -h
```

To generate the Suriconf configuration file, use:

```bash
suriconf init 
``` 

## Github  

Use the Cargo package manager to run the project in `src` directory:

```bash
cargo run
```

To display available options, pass the `-h` flag after `--`:

```bash
cargo run -- -h
```

> [!NOTE]
> All Suriconf parameters must be passed after `--`.

## Output
The expected output should be a successful configuration process that creates `suricata_result.yaml` and `nic_setup.sh`, both with the same timestamp. All outputs are written to the chosen directory. In the `dpdk` capture mode, `nic_setup.sh` also reserves the hugepages.

> [!IMPORTANT]
> Execute `nic_setup.sh` before running Suricata to apply network interface settings.
