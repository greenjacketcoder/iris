//! which rule wins when two for the same app disagree. follows the firewall's
//! filter weights: a scoped rule goes before a whole-app one, then a block
//! before an allow

use crate::rule::{Overridden, PortRange, Rule, RuleAction, RuleScope, StoredRule};

/// the rule that decides `stored`'s traffic instead, while `active` is the
/// current profile. rules are weighed one at a time, so several that only
/// cover `stored` together never count as fully
pub fn overridden(stored: &StoredRule, all: &[StoredRule], active: Option<&str>) -> Option<Overridden> {
    let rule = &stored.rule;
    let in_force = |other: &StoredRule| other.enabled && other.rule.applies_in(active);
    if !in_force(stored) {
        return None;
    }
    all.iter()
        .filter(|other| {
            other.rule.action != rule.action
                && other.rule.direction == rule.direction
                && in_force(other)
                && other.rule.app == rule.app
                && rank(&other.rule) > rank(rule)
        })
        .filter_map(|other| {
            let fully = covers(&other.rule.scope, &rule.scope);
            // a narrower scoped rule is how an exception to a whole-app one is
            // made, so on its own it is nothing to report
            let clashes = other.rule.scope.is_whole_app() == rule.scope.is_whole_app()
                && overlaps(&other.rule.scope, &rule.scope);
            (fully || clashes).then_some((other, fully))
        })
        .max_by_key(|(other, fully)| (*fully, rank(&other.rule)))
        .map(|(other, fully)| Overridden { by: other.id, fully })
}

/// the order the firewall tries an app's rules in, highest first
fn rank(rule: &Rule) -> (bool, bool) {
    (!rule.scope.is_whole_app(), rule.action == RuleAction::Block)
}

/// a rule without ports matches every port, and so does one that lists them all
fn ports(scope: &RuleScope) -> PortRange {
    scope.ports.unwrap_or(PortRange { start: 0, end: u16::MAX })
}

/// whether `outer` matches everything `inner` does. no network covers a scope
/// without one, which reaches both ipv4 and ipv6
fn covers(outer: &RuleScope, inner: &RuleScope) -> bool {
    let (outer_ports, inner_ports) = (ports(outer), ports(inner));
    outer.remote.is_none_or(|net| inner.remote.is_some_and(|other| net.prefix <= other.prefix && net.contains(other.addr)))
        && outer_ports.start <= inner_ports.start
        && inner_ports.end <= outer_ports.end
        && outer.protocol.is_none_or(|protocol| inner.protocol == Some(protocol))
}

/// whether some traffic matches both scopes
fn overlaps(a: &RuleScope, b: &RuleScope) -> bool {
    let (a_ports, b_ports) = (ports(a), ports(b));
    // two networks are either apart or one inside the other
    a.remote.zip(b.remote).is_none_or(|(a, b)| a.contains(b.addr) || b.contains(a.addr))
        && a_ports.start <= b_ports.end
        && b_ports.start <= a_ports.end
        && a.protocol.zip(b.protocol).is_none_or(|(a, b)| a == b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AppId, Direction, Protocol};
    use crate::rule::Cidr;
    use RuleAction::{Allow, Block};

    /// an outbound rule limited by `remote`, `ports` and `protocol`; an empty
    /// string leaves that part open
    fn rule(id: i64, action: RuleAction, remote: &str, ports: &str, protocol: Option<Protocol>) -> StoredRule {
        let scope = RuleScope {
            remote: (!remote.is_empty()).then(|| Cidr::parse(remote).unwrap()),
            ports: (!ports.is_empty()).then(|| PortRange::parse(ports).unwrap()),
            protocol,
        };
        StoredRule {
            id,
            rule: Rule { scope, ..Rule::new(AppId::from_path("c:/a.exe"), Direction::Outbound, action) },
            filter_ids: Vec::new(),
            enabled: true,
            blocked: None,
            overridden: None,
        }
    }

    fn whole(id: i64, action: RuleAction) -> StoredRule {
        rule(id, action, "", "", None)
    }

    fn in_profile(profile: &str, stored: StoredRule) -> StoredRule {
        StoredRule { rule: Rule { profile: Some(profile.into()), ..stored.rule }, ..stored }
    }

    /// how each rule fares with all of them in place, as (winner, fully)
    fn verdicts(rules: &[StoredRule], active: Option<&str>) -> Vec<Option<(i64, bool)>> {
        rules
            .iter()
            .map(|stored| overridden(stored, rules, active).map(|found| (found.by, found.fully)))
            .collect()
    }

    #[test]
    fn an_everywhere_block_overrides_a_profile_allow_only_while_that_profile_is_active() {
        let rules = [whole(1, Block), in_profile("home", whole(2, Allow))];
        assert_eq!(verdicts(&rules, Some("home")), [None, Some((1, true))]);
        assert_eq!(verdicts(&rules, Some("work")), [None, None]);
        assert_eq!(verdicts(&rules, None), [None, None]);
        // the winner has to be in force too
        let rules = [in_profile("home", whole(1, Block)), whole(2, Allow)];
        assert_eq!(verdicts(&rules, Some("home")), [None, Some((1, true))]);
        assert_eq!(verdicts(&rules, None), [None, None]);
    }

    #[test]
    fn a_paused_rule_neither_wins_nor_loses() {
        let paused = |stored| StoredRule { enabled: false, ..stored };
        assert_eq!(verdicts(&[paused(whole(1, Block)), in_profile("home", whole(2, Allow))], Some("home")), [None, None]);
        assert_eq!(verdicts(&[whole(1, Block), paused(in_profile("home", whole(2, Allow)))], Some("home")), [None, None]);
    }

    #[test]
    fn rules_for_another_app_or_direction_or_with_the_same_action_never_conflict() {
        let allow = in_profile("home", whole(2, Allow));
        let mut other_app = whole(1, Block);
        other_app.rule.app = AppId::from_path("c:/b.exe");
        assert_eq!(verdicts(&[other_app, allow.clone()], Some("home")), [None, None]);
        let mut inbound = whole(1, Block);
        inbound.rule.direction = Direction::Inbound;
        assert_eq!(verdicts(&[inbound, allow], Some("home")), [None, None]);
        for action in [Allow, Block] {
            let rules = [
                whole(1, action),
                in_profile("home", whole(2, action)),
                rule(3, action, "", "0-65535", None),
                rule(4, action, "", "443", None),
            ];
            assert_eq!(verdicts(&rules, Some("home")), [None; 4]);
        }
    }

    #[test]
    fn an_exception_to_a_whole_app_rule_is_not_a_conflict() {
        for (exception, general) in [(Block, Allow), (Allow, Block)] {
            for scoped in [
                rule(1, exception, "", "443", None),
                rule(1, exception, "10.0.0.0/8", "", None),
                rule(1, exception, "", "0-65535", Some(Protocol::Tcp)),
                rule(1, exception, "", "1-65535", None),
                // every ipv4 address still leaves ipv6 to the whole-app rule
                rule(1, exception, "0.0.0.0/0", "", None),
                rule(1, exception, "::/0", "", None),
            ] {
                assert_eq!(verdicts(&[scoped.clone(), whole(2, general)], None), [None, None], "{scoped:?}");
            }
        }
    }

    #[test]
    fn a_scoped_rule_for_every_port_overrides_the_whole_app_rule() {
        // the block a spent data quota adds
        let quota = rule(1, Block, "", "0-65535", None);
        assert_eq!(verdicts(&[quota.clone(), whole(2, Allow)], None), [None, Some((1, true))]);
        let scoped = [quota, rule(2, Allow, "10.0.0.0/8", "443", Some(Protocol::Tcp))];
        assert_eq!(verdicts(&scoped, None), [None, Some((1, true))]);
        // an allow for every port beats a whole-app block the same way
        let rules = [whole(1, Block), rule(2, Allow, "", "0-65535", None)];
        assert_eq!(verdicts(&rules, None), [Some((2, true)), None]);
    }

    #[test]
    fn a_scoped_block_overrides_scoped_allows_as_far_as_it_reaches() {
        let (tcp, udp) = (Some(Protocol::Tcp), Some(Protocol::Udp));
        let cases = [
            (("10.0.0.0/8", "", None), ("10.1.0.0/16", "", None), Some(true)),
            (("10.0.0.0/8", "", None), ("10.0.0.0/8", "443", tcp), Some(true)),
            (("10.1.0.0/16", "", None), ("10.0.0.0/8", "", None), Some(false)),
            (("10.0.0.0/8", "", None), ("11.0.0.0/8", "", None), None),
            (("", "80-443", None), ("", "443", None), Some(true)),
            (("", "80-443", None), ("", "400-500", None), Some(false)),
            (("", "80-443", None), ("", "444-500", None), None),
            (("", "443", None), ("10.0.0.0/8", "", None), Some(false)),
            (("", "", tcp), ("", "443", tcp), Some(true)),
            (("", "443", tcp), ("", "443", None), Some(false)),
            (("", "443", tcp), ("", "443", udp), None),
            // a network only ever covers its own family
            (("0.0.0.0/0", "", None), ("8.8.8.8", "", None), Some(true)),
            (("0.0.0.0/0", "", None), ("", "443", None), Some(false)),
            (("0.0.0.0/0", "", None), ("2001:db8::/32", "", None), None),
            (("2001:db8::/32", "", None), ("2001:db8:1::/48", "", None), Some(true)),
            (("2001:db8:1::/48", "", None), ("2001:db8::/32", "", None), Some(false)),
            (("::/0", "", None), ("10.0.0.0/8", "", None), None),
        ];
        for (block, allow, fully) in cases {
            let rules = [rule(1, Block, block.0, block.1, block.2), rule(2, Allow, allow.0, allow.1, allow.2)];
            assert_eq!(verdicts(&rules, None), [None, fully.map(|fully| (1, fully))], "{block:?} over {allow:?}");
        }
    }

    #[test]
    fn the_rule_that_decides_the_most_is_named() {
        let allow = rule(9, Allow, "10.1.0.0/16", "443", None);
        let part = rule(1, Block, "10.1.1.0/24", "", None);
        let all = rule(2, Block, "10.0.0.0/8", "", None);
        for rules in [[allow.clone(), part.clone(), all.clone()], [allow.clone(), all, part.clone()]] {
            assert_eq!(verdicts(&rules, None)[0], Some((2, true)));
        }
        // halves that add up to the whole are still only partial
        let halves = [allow, rule(1, Block, "10.1.0.0/17", "", None), rule(2, Block, "10.1.128.0/17", "", None)];
        assert!(matches!(verdicts(&halves, None)[0], Some((_, false))));
        // a quota block goes before the whole-app block, so it is the one in the way
        let home = in_profile("home", whole(9, Allow));
        let quota = rule(1, Block, "", "0-65535", None);
        for rules in [[home.clone(), quota.clone(), whole(2, Block)], [home, whole(2, Block), quota]] {
            assert_eq!(verdicts(&rules, Some("home"))[0], Some((1, true)));
        }
    }
}
