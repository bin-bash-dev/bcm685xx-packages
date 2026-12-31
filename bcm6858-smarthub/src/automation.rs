// SPDX-License-Identifier: GPL-2.0-or-later
//! Local offline automation rule engine for `bcm6858-smarthub`.

use crate::config::{now_unix_secs, AutoEvent, AutoRuleCfg, RuntimeConfig, RuntimeState};
use crate::hw;
use std::collections::HashMap;

pub struct AutomationEngine {
    last_fired: HashMap<String, u64>,
}

impl AutomationEngine {
    pub fn new() -> Self {
        Self {
            last_fired: HashMap::new(),
        }
    }

    pub fn evaluate(&mut self, cfg: &RuntimeConfig, state: &mut RuntimeState) -> Vec<String> {
        let now = now_unix_secs();
        let mut mqtt_alerts = Vec::new();
        state.automation.rules_count = cfg.rules.iter().filter(|r| r.enabled).count();

        for rule in &cfg.rules {
            if !rule.enabled {
                continue;
            }
            let cooldown = rule.cooldown_secs.max(5);
            if let Some(&prev) = self.last_fired.get(&rule.id) {
                if now.saturating_sub(prev) < cooldown {
                    continue;
                }
            }

            let matched = match_trigger(rule, state);
            if let Some(reason) = matched {
                self.last_fired.insert(rule.id.clone(), now);
                execute_action(rule, cfg, state, &reason, &mut mqtt_alerts);
                state.automation.triggers_total = state.automation.triggers_total.saturating_add(1);
                state.automation.recent_events.insert(
                    0,
                    AutoEvent {
                        ts: now,
                        rule_id: rule.id.clone(),
                        rule_name: if rule.name.is_empty() {
                            rule.id.clone()
                        } else {
                            rule.name.clone()
                        },
                        detail: format!("{} -> {}", reason, rule.action),
                    },
                );
                if state.automation.recent_events.len() > 24 {
                    state.automation.recent_events.truncate(24);
                }
            }
        }
        mqtt_alerts
    }
}

fn match_trigger(rule: &AutoRuleCfg, state: &RuntimeState) -> Option<String> {
    match rule.trigger.as_str() {
        "soc_temp_gt" => {
            let t = state.router_hw.soc_temp_c?;
            (t > rule.threshold).then(|| format!("SoC {:.1}C > {:.1}C", t, rule.threshold))
        }
        "soc_temp_lt" => {
            let t = state.router_hw.soc_temp_c?;
            (t < rule.threshold).then(|| format!("SoC {:.1}C < {:.1}C", t, rule.threshold))
        }
        "phy_temp_gt" => {
            let t = state.router_hw.phy10g_temp_c?;
            (t > rule.threshold).then(|| format!("10G PHY {:.1}C > {:.1}C", t, rule.threshold))
        }
        "ble_temp_gt" => {
            for dev in state.ble.devices.values() {
                if !rule.target_mac.is_empty()
                    && !dev.mac.eq_ignore_ascii_case(rule.target_mac.trim())
                {
                    continue;
                }
                if let Some(t) = dev.temp_c {
                    if t > rule.threshold {
                        return Some(format!(
                            "BLE {} {:.1}C > {:.1}C",
                            dev.name, t, rule.threshold
                        ));
                    }
                }
            }
            None
        }
        "ble_temp_lt" => {
            for dev in state.ble.devices.values() {
                if !rule.target_mac.is_empty()
                    && !dev.mac.eq_ignore_ascii_case(rule.target_mac.trim())
                {
                    continue;
                }
                if let Some(t) = dev.temp_c {
                    if t < rule.threshold {
                        return Some(format!(
                            "BLE {} {:.1}C < {:.1}C",
                            dev.name, t, rule.threshold
                        ));
                    }
                }
            }
            None
        }
        "ble_humid_gt" => {
            for dev in state.ble.devices.values() {
                if !rule.target_mac.is_empty()
                    && !dev.mac.eq_ignore_ascii_case(rule.target_mac.trim())
                {
                    continue;
                }
                if let Some(h) = dev.humidity_pct {
                    if h > rule.threshold {
                        return Some(format!(
                            "BLE {} {:.1}% > {:.1}%",
                            dev.name, h, rule.threshold
                        ));
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn execute_action(
    rule: &AutoRuleCfg,
    cfg: &RuntimeConfig,
    state: &mut RuntimeState,
    reason: &str,
    mqtt_alerts: &mut Vec<String>,
) {
    match rule.action.as_str() {
        "led_alarm_on" => hw::set_alarm_led(true),
        "led_alarm_off" => hw::set_alarm_led(false),
        "night_mode_on" => {
            state.router_hw.night_mode = true;
            hw::apply_night_mode(true, cfg.panel_leds, state.ble.hci_up, true);
        }
        "night_mode_off" => {
            state.router_hw.night_mode = false;
            hw::apply_night_mode(false, cfg.panel_leds, state.ble.hci_up, true);
        }
        "mqtt_alert" => {
            mqtt_alerts.push(format!("{}: {}", rule.name, reason));
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_soc_temp_trigger_and_cooldown() {
        let mut cfg = RuntimeConfig::default();
        cfg.rules.push(AutoRuleCfg {
            id: "r1".into(),
            name: "Overtemp".into(),
            enabled: true,
            trigger: "soc_temp_gt".into(),
            target_mac: String::new(),
            threshold: 75.0,
            action: "mqtt_alert".into(),
            cooldown_secs: 60,
        });
        let mut state = RuntimeState::default();
        state.router_hw.soc_temp_c = Some(78.5);

        let mut eng = AutomationEngine::new();
        let a1 = eng.evaluate(&cfg, &mut state);
        assert_eq!(a1.len(), 1);
        assert_eq!(state.automation.triggers_total, 1);

        // Cooldown prevents immediate duplicate firing
        let a2 = eng.evaluate(&cfg, &mut state);
        assert!(a2.is_empty());
        assert_eq!(state.automation.triggers_total, 1);
    }
}
