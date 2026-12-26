//! app groups: one name for several apps, so one choice can cover them all.

use crate::rule::clean_note;
use crate::AppId;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};

const GROUPS_MAX: usize = 100;
/// how many apps all groups may hold together
const GROUP_APPS_MAX: usize = 5_000;

/// apps the user named together. being in a group changes nothing by itself
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppGroup {
    pub name: String,
    pub apps: Vec<AppId>,
}

/// `groups` as they are kept, with the names trimmed and each app listed once,
/// or why they cannot be
pub fn checked_groups(groups: &[AppGroup]) -> Result<Vec<AppGroup>, String> {
    if groups.len() > GROUPS_MAX {
        return Err(format!("at most {GROUPS_MAX} groups can be kept"));
    }
    if groups.iter().map(|group| group.apps.len()).sum::<usize>() > GROUP_APPS_MAX {
        return Err(format!("the groups can hold at most {GROUP_APPS_MAX} apps together"));
    }
    let mut names = HashSet::new();
    let checked = |group: &AppGroup| {
        let name = clean_note(&group.name).ok_or("a group needs a name")?;
        if !names.insert(name.to_lowercase()) {
            return Err(format!("two groups are named {name}"));
        }
        let apps: BTreeSet<AppId> = group.apps.iter().map(|app| AppId::from_path(app.as_str())).collect();
        Ok(AppGroup { name, apps: apps.into_iter().filter(|app| !app.as_str().is_empty()).collect() })
    };
    groups.iter().map(checked).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_are_tidied_or_refused_with_a_reason() {
        let group = |name: &str, apps: &[&str]| AppGroup { name: name.into(), apps: apps.iter().map(|app| AppId((*app).into())).collect() };
        let kept = checked_groups(&[group(" Games\n", &[r"C:\Apps\B.exe", r"c:\apps\a.exe", r"c:\apps\b.exe", " "])]).unwrap();
        assert_eq!(kept, [group("Games", &[r"c:\apps\a.exe", r"c:\apps\b.exe"])]);
        assert_eq!(checked_groups(&kept).unwrap(), kept);
        for (bad, why) in [
            (vec![group(" ", &[])], "needs a name"),
            (vec![group("Games", &[]), group("games ", &[])], "two groups are named"),
            (vec![group("Games", &[]); GROUPS_MAX + 1], "at most 100 groups"),
            (vec![group("Games", &vec!["a"; GROUP_APPS_MAX + 1])], "at most 5000 apps"),
        ] {
            assert!(checked_groups(&bad).unwrap_err().contains(why), "{why}");
        }
    }
}
