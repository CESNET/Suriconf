/*
Author(s): Eliška Červinková <eliska.cervinkova@cesnet.cz>
Copyright: (C) 2026 CESNET, z.s.p.o.
SPDX-License-Identifier: BSD-3-Clause

This file tunes the rule matching part of the Suricata configuration.
*/

use crate::structures::Modules;
use crate::suricata::build_info_supports;
use crate::yaml::{Suriconf, get_root_mapping, set_mapping_section};
use serde_yaml_ng::Value;

pub fn check_hyperscan(
    suricata_string: &mut Value,
    suriconf: &Suriconf,
    build_info: &str,
) -> Result<(), String> {
    if !build_info_supports(build_info, "Hyperscan support") {
        log::warn!(
            "Suricata was built without Hyperscan support. Pattern matching performance will be reduced."
        );
        return Ok(());
    }

    if !suriconf.modules.contains(&Modules::HyperscanRules) {
        return Ok(());
    }

    if !cfg!(any(target_arch = "x86", target_arch = "x86_64")) {
        log::warn!(
            "Hyperscan is only for Intel x86 based processor architectures at this time. \
            For ARM processors, vectorscan is a drop in replacement for hyperscan, \
            https://github.com/VectorCamp/vectorscan."
        );
    }

    let cache_path = suriconf
        .res_dir
        .to_str()
        .ok_or_else(|| String::from("The res-dir path is not valid UTF-8."))?;

    let root = get_root_mapping(suricata_string)?;

    for key in ["mpm-algo", "spm-algo"] {
        if let Some(algo) = root.get_mut(key) {
            let current = match algo.as_str() {
                Some("auto" | "hs") => continue,
                Some(current) => current.to_string(),
                None => format!("{algo:?}"),
            };
            log::warn!(
                "Suricata config has {key}: {current}, changing it to auto so Hyperscan is used."
            );
            *algo = Value::String("auto".to_string());
        }
    }

    let detect = set_mapping_section(
        root,
        "detect",
        [
            ("profile", Value::String("high".to_string())),
            ("sgh-mpm-caching", Value::String("yes".to_string())),
            (
                "sgh-mpm-caching-path",
                Value::String(cache_path.to_string()),
            ),
            ("sgh-mpm-caching-max-age", Value::String("7d".to_string())),
        ],
    )?;

    if let Some(caching) = detect.get_mut("sgh-mpm-caching") {
        let current = caching.as_str();
        match current.as_deref() {
            Some("yes" | "true" | "on" | "1") => {}
            _ => {
                log::warn!(
                    "Suricata config has detect.sgh-mpm-caching: {caching:?}, changing it to yes so the Hyperscan cache is used."
                );
                *caching = Value::String("yes".to_string());
            }
        }
    }

    if let Some(path) = detect.get_mut("sgh-mpm-caching-path") {
        if path.is_null() {
            *path = Value::String(cache_path.to_string());
        }
    }

    if let Some(profile) = detect.get_mut("profile") {
        let current = profile.as_str().map(str::to_string);
        if let Some(current @ ("low" | "medium")) = current.as_deref() {
            log::warn!(
                "Suricata config has detect.profile: {current}, changing it to high because it is recommended with Hyperscan."
            );
            *profile = Value::String("high".to_string());
        }
    }

    if let Some(context) = detect.get_mut("sgh-mpm-context") {
        if context.as_str() == Some("full") {
            log::warn!(
                "Suricata config has detect.sgh-mpm-context: full, changing it to auto because it is not recommended with Hyperscan."
            );
            *context = Value::String("auto".to_string());
        }
    }
    Ok(())
}
