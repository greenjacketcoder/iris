//! per-app allow/block enforcement via the Windows Filtering Platform. iris owns
//! a provider and a sublayer, and adds one filter per (app, direction, ip
//! family) that matches the app's image path at the ALE connect / recv-accept
//! layer. filters are keyed by the app-id blob WFP derives from the exe path.
//!
//! the byte-blob lifetime is the classic hazard here: the blob returned by
//! FwpmGetAppIdFromFileName0 must stay alive across FwpmFilterAdd0, so it is
//! freed only after the add returns.

use iris_core::{Direction, EngineError, EngineResult, Protocol, RuleAction, RuleScope, ThreatRanges};
use std::collections::HashMap;
use std::net::IpAddr;
use std::ptr;
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    LocalFree, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, HANDLE, HLOCAL,
};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
    FwpmFilterDeleteById0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmProviderAdd0, FwpmProviderDeleteByKey0, FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0,
    FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
    FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_ALE_USER_ID, FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
    FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_FILTER_ENUM_TEMPLATE0, FWPM_FILTER_FLAG_PERSISTENT,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_PROVIDER0,
    FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_ACTION_TYPE, FWP_BYTE_ARRAY16, FWP_BYTE_ARRAY16_TYPE,
    FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0, FWP_FILTER_ENUM_OVERLAPPING,
    FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_NONE_SET, FWP_MATCH_RANGE, FWP_RANGE0, FWP_RANGE_TYPE,
    FWP_SECURITY_DESCRIPTOR_TYPE, FWP_UINT16, FWP_UINT32, FWP_UINT64, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK,
    FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWP_VALUE0,
    FWPM_PROVIDER_FLAG_PERSISTENT, FWPM_SUBLAYER_FLAG_PERSISTENT,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::PSECURITY_DESCRIPTOR;
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;

// iris's own provider + sublayer, so our filters are enumerable and removable as
// a group and invisible to the Windows Defender Firewall UI.
const IRIS_PROVIDER: GUID = GUID::from_values(
    0x6b1a3e10,
    0x9f2c,
    0x4d5b,
    [0xa1, 0x77, 0x3c, 0x88, 0x12, 0x44, 0x9e, 0x01],
);
const IRIS_SUBLAYER: GUID = GUID::from_values(
    0x6b1a3e11,
    0x9f2c,
    0x4d5b,
    [0xa1, 0x77, 0x3c, 0x88, 0x12, 0x44, 0x9e, 0x02],
);

/// filter weights inside iris's sublayer. WFP evaluates the highest weight
/// first and stops at the first permit or block, so a per-app decision must
/// outrank the ask-mode catch-all that sits underneath everything.
/// see: Filter Arbitration, learn.microsoft.com/windows/win32/fwp/filter-arbitration
/// an explicit decision the user made, which must win over everything below
const WEIGHT_APP_RULE: u64 = 0x2000;
/// a decision limited to some hosts, ports, or a protocol. it must outrank the
/// app's whole-traffic rule, or "allow this app, but block it reaching x" could
/// never take effect
const WEIGHT_SCOPED_RULE: u64 = 0x3000;
/// lockdown denies everything non-loopback, above every rule the user made
const WEIGHT_LOCKDOWN: u64 = 0x4000;
/// threat-feed addresses are blocked for every app, even one the user allowed
/// to reach them; switching the feed off is the way out of a false positive
const WEIGHT_THREAT_FEED: u64 = 0x3800;
/// remote-address conditions per feed filter. conditions on the same field are
/// ORed, so one filter carries many ranges instead of one filter per address.
/// the chunk size is a guess, not measured against BFE limits
const FEED_CONDITIONS_PER_FILTER: usize = 1000;
/// a permit seeded for an app the user had already accepted before ask mode
/// existed. it has to beat the catch-all deny but lose to a real block rule, or
/// a block could be shadowed by the app's own grandfathered permit.
const WEIGHT_SEEDED_TRUST: u64 = 0x1000;
/// windows' own name lookup and address renewal while ask mode is on. nobody
/// chose these, so they beat only the catch-all: every decision the user made,
/// the threat feeds and lockdown all come first
const WEIGHT_NETWORK_PERMIT: u64 = 0x0800;
/// the ask-mode catch-all, underneath every decision
const WEIGHT_ASK_FALLBACK: u64 = 0x0100;

/// filter names, which also identify a previous run's filters to adopt
const RULE_LABEL: &str = "Iris rule";
const ASK_LABEL: &str = "Iris ask mode";
const LOCKDOWN_LABEL: &str = "Iris lockdown";
const FEED_LABEL: &str = "Iris threat feed";
const NETWORK_LABEL: &str = "Iris ask mode network";

/// the SIDs of the DNS Client and DHCP Client services. windows derives them
/// from the service names alone, so they are the same on every PC, and having
/// them here leaves no account lookup to fail while the engine starts
const DNS_CLIENT_SID: &str = "S-1-5-80-859482183-879914841-863379149-1145462774-2388618682";
const DHCP_CLIENT_SID: &str = "S-1-5-80-2940520708-3855866260-481812779-327648279-1710889582";

/// one kind of traffic a windows service keeps while ask mode is on
struct NetworkPermit {
    service: &'static str,
    layer: GUID,
    protocol: Protocol,
    local: Option<u16>,
    remote: u16,
}

const fn dns_permit(layer: GUID, protocol: Protocol) -> NetworkPermit {
    NetworkPermit { service: DNS_CLIENT_SID, layer, protocol, local: None, remote: 53 }
}

const fn dhcp_permit(layer: GUID, local: u16, remote: u16) -> NetworkPermit {
    NetworkPermit { service: DHCP_CLIENT_SID, layer, protocol: Protocol::Udp, local: Some(local), remote }
}

/// DNS needs no inbound filter, its replies belong to the outbound flow. a DHCP
/// request is broadcast or multicast, so the server's reply matches no flow
/// and arrives as a new inbound one
const NETWORK_PERMITS: [NetworkPermit; 8] = [
    dns_permit(FWPM_LAYER_ALE_AUTH_CONNECT_V4, Protocol::Udp),
    dns_permit(FWPM_LAYER_ALE_AUTH_CONNECT_V4, Protocol::Tcp),
    dns_permit(FWPM_LAYER_ALE_AUTH_CONNECT_V6, Protocol::Udp),
    dns_permit(FWPM_LAYER_ALE_AUTH_CONNECT_V6, Protocol::Tcp),
    dhcp_permit(FWPM_LAYER_ALE_AUTH_CONNECT_V4, 68, 67),
    dhcp_permit(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, 68, 67),
    dhcp_permit(FWPM_LAYER_ALE_AUTH_CONNECT_V6, 546, 547),
    dhcp_permit(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, 546, 547),
];

impl NetworkPermit {
    /// the path alone would not do: any program can start its own svchost.exe
    /// and run code in it, but only the service manager puts a service's SID in
    /// a process
    fn conditions(&self, app_id: *mut FWP_BYTE_BLOB, service: *mut FWP_BYTE_BLOB) -> Vec<FWPM_FILTER_CONDITION0> {
        let mut conditions = vec![
            app_condition(app_id),
            service_condition(service),
            protocol_condition(self.protocol),
            port_condition(FWPM_CONDITION_IP_REMOTE_PORT, self.remote),
        ];
        conditions.extend(self.local.map(|port| port_condition(FWPM_CONDITION_IP_LOCAL_PORT, port)));
        conditions
    }
}

/// a security descriptor only one service passes, in the form a user condition
/// takes. WFP reads it by pointer, so it must outlive the filter add
struct ServiceMatch(FWP_BYTE_BLOB);

impl ServiceMatch {
    fn new(sid: &str) -> EngineResult<ServiceMatch> {
        // CC is the right WFP asks for, FWP_ACTRL_MATCH_FILTER
        let sddl = wide(&format!("O:SYG:SYD:(A;;CC;;;{sid})"));
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        let mut size = 0;
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut descriptor,
                Some(&mut size),
            )
        }
        .map_err(|error| EngineError::Os(format!("no security descriptor for service {sid}: {error}")))?;
        Ok(ServiceMatch(FWP_BYTE_BLOB { size, data: descriptor.0.cast() }))
    }
}

impl Drop for ServiceMatch {
    fn drop(&mut self) {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.0.data.cast())));
        }
    }
}

/// an open WFP engine session with iris's provider + sublayer provisioned
pub struct Wfp {
    engine: HANDLE,
    /// the catch-all filters backing ask mode, empty when ask mode is off, each
    /// paired with the direction its layer represents
    ask_filters: Vec<(u64, Direction)>,
    /// the DNS and DHCP permits that go in and out with ask mode, and any that
    /// would not delete
    network_permits: Vec<u64>,
    /// this run put a whole set of them in, which the ids alone cannot show:
    /// they may be leftovers, or adopted from an older build
    network_permitted: bool,
    /// the live classify-drop subscription that turns ask-mode denials into
    /// prompts and iris's other drops into log rows; present only while some
    /// iris filter can drop
    events: Option<crate::netevent::NetEvents>,
    /// the receiving end of that subscription, handed to the service once
    denied: Option<std::sync::mpsc::Receiver<crate::netevent::DeniedConnection>>,
    /// the sending end, kept for the engine's life so ask mode switched off and
    /// back on feeds the receiver the service already holds
    denied_tx: std::sync::mpsc::SyncSender<crate::netevent::DeniedConnection>,
    /// every drop by an iris filter, for the blocked-connection log
    blocked: Option<std::sync::mpsc::Receiver<crate::netevent::DeniedConnection>>,
    blocked_tx: std::sync::mpsc::SyncSender<crate::netevent::DeniedConnection>,
    /// the filters behind block rules, each with its layer's direction
    rule_blocks: HashMap<u64, Direction>,
    /// the deny-everything filters behind lockdown, empty when it is off
    lockdown_filters: Vec<(u64, Direction)>,
    /// the all-app blocks behind the enabled threat feeds
    feed_filters: Vec<(u64, Direction)>,
    /// set while a transaction is open, to the filter lists as they stood when
    /// it began: changes take effect together at commit, and the drop
    /// subscription, which cannot change inside one, follows then
    before: Option<FilterLists>,
}

/// the lists of filters in force, kept so an aborted transaction can put them
/// back beside the filters Windows puts back
struct FilterLists {
    ask_filters: Vec<(u64, Direction)>,
    network_permits: Vec<u64>,
    network_permitted: bool,
    rule_blocks: HashMap<u64, Direction>,
    lockdown_filters: Vec<(u64, Direction)>,
    feed_filters: Vec<(u64, Direction)>,
}

// a WFP engine handle is safe to use from any thread; the rule store guards all
// access behind a mutex, so a single Send assertion is enough
unsafe impl Send for Wfp {}

/// ask-mode denials buffered for the prompt publisher before new ones drop
const DENIED_QUEUE: usize = 1024;

use iris_core::wide;

fn ok(rc: u32) -> bool {
    rc == ERROR_SUCCESS.0
}

impl Wfp {
    /// open the engine and ensure iris's provider + sublayer exist
    pub fn open() -> EngineResult<Wfp> {
        unsafe {
            let (denied_tx, denied) = std::sync::mpsc::sync_channel(DENIED_QUEUE);
            let (blocked_tx, blocked) = std::sync::mpsc::sync_channel(DENIED_QUEUE);
            let mut engine = HANDLE::default();
            let rc = FwpmEngineOpen0(None, RPC_C_AUTHN_WINNT, None, None, &mut engine);
            if !ok(rc) {
                return Err(EngineError::Os(format!("FwpmEngineOpen0 failed: {rc:#x}")));
            }
            let mut wfp = Wfp {
                engine,
                ask_filters: Vec::new(),
                network_permits: Vec::new(),
                network_permitted: false,
                events: None,
                denied: Some(denied),
                denied_tx,
                blocked: Some(blocked),
                blocked_tx,
                rule_blocks: HashMap::new(),
                lockdown_filters: Vec::new(),
                feed_filters: Vec::new(),
                before: None,
            };
            // uninstall and --clear-firewall open the engine only to remove our
            // objects, so a failed add must not stop them; reset reports it at startup
            if let Err(error) = wfp.ensure_objects() {
                tracing::warn!("{error}");
            }
            Ok(wfp)
        }
    }

    unsafe fn ensure_objects(&mut self) -> EngineResult<()> {
        const ALREADY_EXISTS: u32 = 0x8032_0009;
        let mut name = wide("Iris");
        let mut provider: FWPM_PROVIDER0 = std::mem::zeroed();
        provider.providerKey = IRIS_PROVIDER;
        provider.displayData = FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_mut_ptr()),
            description: PWSTR(name.as_mut_ptr()),
        };
        // FWP_E_ALREADY_EXISTS is fine on a warm start
        provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
        let rc = FwpmProviderAdd0(self.engine, &provider, None);
        if !ok(rc) && rc != ALREADY_EXISTS {
            return Err(EngineError::Os(format!("FwpmProviderAdd0 failed: {rc:#x}")));
        }

        let mut sublayer: FWPM_SUBLAYER0 = std::mem::zeroed();
        sublayer.subLayerKey = IRIS_SUBLAYER;
        sublayer.displayData = FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_mut_ptr()),
            description: PWSTR(name.as_mut_ptr()),
        };
        sublayer.providerKey = &IRIS_PROVIDER as *const _ as *mut _;
        sublayer.weight = 0x8000;
        // persistent like the filters: a non-persistent sublayer rejects
        // persistent filter adds with FWP_E_LIFETIME_MISMATCH
        sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
        let rc = FwpmSubLayerAdd0(self.engine, &sublayer, None);
        if !ok(rc) && rc != ALREADY_EXISTS {
            return Err(EngineError::Os(format!("FwpmSubLayerAdd0 failed: {rc:#x}")));
        }
        Ok(())
    }

    /// wipe every iris filter, then leave a clean provider + sublayer in place.
    /// called on startup before rules re-apply. the filters must be deleted
    /// first: our objects are non-dynamic and persist in the base filtering
    /// engine across a service-process restart, and deleting a sublayer that
    /// still holds filters fails with FWP_E_IN_USE, so a bare delete leaves the
    /// old run's filters enforcing and piles up duplicates on every restart.
    pub fn reset(&mut self) -> EngineResult<()> {
        unsafe {
            self.clear_filters();
            self.ask_filters.clear();
            self.network_permits.clear();
            self.network_permitted = false;
            self.lockdown_filters.clear();
            self.feed_filters.clear();
            self.rule_blocks.clear();
            self.events = None;
            // now that the sublayer is empty this succeeds; a fresh install
            // reports FWP_E_SUBLAYER_NOT_FOUND, which ensure_objects then fixes
            let _ = FwpmSubLayerDeleteByKey0(self.engine, &IRIS_SUBLAYER);
            self.ensure_objects()
        }
    }

    /// start a transaction: every change until [`Self::commit`] takes effect at
    /// once, or not at all. start-up runs its wipe and re-apply inside one, so
    /// the machine is never left without its rules, mode and feed blocks
    pub fn begin(&mut self) -> EngineResult<()> {
        let rc = unsafe { FwpmTransactionBegin0(self.engine, 0) };
        if !ok(rc) {
            return Err(EngineError::Os(format!("FwpmTransactionBegin0 failed: {rc:#x}")));
        }
        self.before = Some(FilterLists {
            ask_filters: self.ask_filters.clone(),
            network_permits: self.network_permits.clone(),
            network_permitted: self.network_permitted,
            rule_blocks: self.rule_blocks.clone(),
            lockdown_filters: self.lockdown_filters.clone(),
            feed_filters: self.feed_filters.clone(),
        });
        Ok(())
    }

    /// commit the open transaction, or abort it if the commit fails; then point
    /// the drop subscription at the filters now in force
    pub fn commit(&mut self) -> EngineResult<()> {
        let rc = unsafe { FwpmTransactionCommit0(self.engine) };
        if !ok(rc) {
            self.abort();
            return Err(EngineError::Os(format!("FwpmTransactionCommit0 failed: {rc:#x}")));
        }
        self.before = None;
        self.watch_blocks();
        Ok(())
    }

    /// undo every change since [`Self::begin`]
    pub fn abort(&mut self) {
        let Some(before) = self.before.take() else { return };
        let rc = unsafe { FwpmTransactionAbort0(self.engine) };
        if !ok(rc) {
            tracing::error!("FwpmTransactionAbort0 failed: {rc:#x}");
        }
        self.ask_filters = before.ask_filters;
        self.network_permits = before.network_permits;
        self.network_permitted = before.network_permitted;
        self.rule_blocks = before.rule_blocks;
        self.lockdown_filters = before.lockdown_filters;
        self.feed_filters = before.feed_filters;
        self.watch_blocks();
    }

    /// take over the ask-mode, lockdown and threat-feed filters a previous run left in
    /// force, so switching the mode off removes them and the mode reported is
    /// the one enforced. used when the rules file is unreadable and the old
    /// filters stay on purpose, instead of a reset. returns the ids of its rule
    /// filters, for when the rules they stood for are replaced
    pub fn adopt_catch_alls(&mut self) -> Vec<u64> {
        let (mut ask, mut lockdown, mut feed) = (Vec::new(), Vec::new(), Vec::new());
        let (mut network, mut rules) = (Vec::new(), Vec::new());
        unsafe {
            self.each_filter(|filter, direction| {
                let name = if filter.displayData.name.is_null() {
                    String::new()
                } else {
                    filter.displayData.name.to_string().unwrap_or_default()
                };
                let adopted = (filter.filterId, direction);
                match name.as_str() {
                    ASK_LABEL => ask.push(adopted),
                    LOCKDOWN_LABEL => lockdown.push(adopted),
                    FEED_LABEL => feed.push(adopted),
                    NETWORK_LABEL => network.push(filter.filterId),
                    RULE_LABEL => rules.push(filter.filterId),
                    _ => {}
                }
            });
        }
        tracing::warn!(
            ask = ask.len(),
            lockdown = lockdown.len(),
            feed = feed.len(),
            network = network.len(),
            "kept the previous run's mode and feed filters in force"
        );
        self.ask_filters = ask;
        self.lockdown_filters = lockdown;
        self.feed_filters = feed;
        self.network_permits = network;
        self.watch_blocks();
        rules
    }

    /// take iris out of the filtering engine entirely: every filter, then the
    /// sublayer and provider. this is the uninstall and recovery path, so an
    /// engine that crashed in ask mode never leaves a machine-wide deny behind
    pub fn remove_everything(&mut self) -> EngineResult<()> {
        const SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
        const PROVIDER_NOT_FOUND: u32 = 0x8032_0005;
        unsafe {
            self.events = None;
            self.clear_filters();
            self.ask_filters.clear();
            self.network_permits.clear();
            self.lockdown_filters.clear();
            self.feed_filters.clear();
            self.rule_blocks.clear();
            let rc = FwpmSubLayerDeleteByKey0(self.engine, &IRIS_SUBLAYER);
            if !ok(rc) && rc != SUBLAYER_NOT_FOUND {
                return Err(EngineError::Os(format!("could not delete the iris sublayer: {rc:#x}")));
            }
            let rc = FwpmProviderDeleteByKey0(self.engine, &IRIS_PROVIDER);
            if !ok(rc) && rc != PROVIDER_NOT_FOUND {
                return Err(EngineError::Os(format!("could not delete the iris provider: {rc:#x}")));
            }
        }
        Ok(())
    }

    /// enumerate and delete every filter iris owns.
    ///
    /// persistent filters from a previous run are included by default; the enum
    /// template's flags field stays zero for that reason.
    unsafe fn clear_filters(&self) {
        self.each_filter(|filter, _| {
            let _ = FwpmFilterDeleteById0(self.engine, filter.filterId);
        });
    }

    /// visit every filter iris owns, with its layer's direction. we only ever
    /// add at the four ALE connect / recv-accept layers, so enumerating those
    /// by our provider key covers all of them
    unsafe fn each_filter(&self, mut visit: impl FnMut(&FWPM_FILTER0, Direction)) {
        const LAYERS: [(GUID, Direction); 4] = [
            (FWPM_LAYER_ALE_AUTH_CONNECT_V4, Direction::Outbound),
            (FWPM_LAYER_ALE_AUTH_CONNECT_V6, Direction::Outbound),
            (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, Direction::Inbound),
            (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, Direction::Inbound),
        ];
        for (layer, direction) in LAYERS {
            let mut provider_key = IRIS_PROVIDER;
            let mut template: FWPM_FILTER_ENUM_TEMPLATE0 = std::mem::zeroed();
            template.providerKey = &mut provider_key;
            template.layerKey = layer;
            template.enumType = FWP_FILTER_ENUM_OVERLAPPING;
            template.actionMask = 0xFFFF_FFFF;

            let mut enum_handle = HANDLE::default();
            if !ok(FwpmFilterCreateEnumHandle0(
                self.engine,
                Some(&template),
                &mut enum_handle,
            )) {
                continue;
            }
            loop {
                let mut entries: *mut *mut FWPM_FILTER0 = ptr::null_mut();
                let mut returned: u32 = 0;
                let rc = FwpmFilterEnum0(self.engine, enum_handle, 64, &mut entries, &mut returned);
                if !ok(rc) || returned == 0 || entries.is_null() {
                    break;
                }
                let slice = std::slice::from_raw_parts(entries, returned as usize);
                for &f in slice {
                    if !f.is_null() {
                        visit(&*f, direction);
                    }
                }
                FwpmFreeMemory0(&mut (entries as *mut core::ffi::c_void));
                if returned < 64 {
                    break;
                }
            }
            let _ = FwpmFilterDestroyEnumHandle0(self.engine, enum_handle);
        }
    }

    fn layers(direction: Direction) -> [GUID; 2] {
        match direction {
            Direction::Outbound => [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ],
            Direction::Inbound => [
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            ],
        }
    }

    /// enforce a rule for one app; returns the backing filter ids (one per ip
    /// family the scope reaches) to store for later removal
    pub fn apply(
        &mut self,
        path: &str,
        direction: Direction,
        action: RuleAction,
        scope: &RuleScope,
    ) -> EngineResult<Vec<u64>> {
        let ids = self.apply_weighted(path, direction, action, scope, &rule_weight(action, scope))?;
        if action == RuleAction::Block {
            self.rule_blocks.extend(ids.iter().map(|id| (*id, direction)));
            self.watch_blocks();
        }
        Ok(ids)
    }

    fn apply_weighted(
        &mut self,
        path: &str,
        direction: Direction,
        action: RuleAction,
        scope: &RuleScope,
        rule_weight: &u64,
    ) -> EngineResult<Vec<u64>> {
        unsafe {
            let file = wide(path);
            let mut app_id: *mut FWP_BYTE_BLOB = ptr::null_mut();
            let rc = FwpmGetAppIdFromFileName0(PCWSTR(file.as_ptr()), &mut app_id);
            if !ok(rc) || app_id.is_null() {
                return Err(app_id_error(path, rc));
            }

            let action_type = match action {
                RuleAction::Block => FWP_ACTION_BLOCK,
                RuleAction::Allow => FWP_ACTION_PERMIT,
            };

            // condition values are passed by pointer, so they live out here
            // until every add that references them has returned
            let mut values = ScopeValues::default();
            let mut ids = Vec::with_capacity(2);
            let mut result = Ok(());
            for (layer, v6) in Self::layers(direction).into_iter().zip([false, true]) {
                if scope.remote.is_some_and(|remote| remote.addr.is_ipv6() != v6) {
                    continue;
                }
                let mut conditions = vec![app_condition(app_id)];
                if action == RuleAction::Block {
                    conditions.push(non_loopback_condition());
                }
                conditions.extend(scope_conditions(scope, &mut values));

                let mut name = wide(RULE_LABEL);
                let mut filter: FWPM_FILTER0 = std::mem::zeroed();
                filter.displayData = FWPM_DISPLAY_DATA0 {
                    name: PWSTR(name.as_mut_ptr()),
                    description: PWSTR(name.as_mut_ptr()),
                };
                filter.providerKey = &IRIS_PROVIDER as *const _ as *mut _;
                filter.layerKey = layer;
                filter.subLayerKey = IRIS_SUBLAYER;
                filter.weight = weight(rule_weight);
                // survive an ungraceful engine exit; the next startup wipes and
                // re-applies from the rules file either way
                filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
                filter.numFilterConditions = conditions.len() as u32;
                filter.filterCondition = conditions.as_mut_ptr();
                filter.action = FWPM_ACTION0 {
                    r#type: action_type,
                    Anonymous: std::mem::zeroed(),
                };

                let mut id: u64 = 0;
                let rc = FwpmFilterAdd0(self.engine, &filter, None, Some(&mut id));
                if ok(rc) {
                    ids.push(id);
                } else {
                    result = Err(EngineError::Os(format!("FwpmFilterAdd0 failed: {rc:#x}")));
                    break;
                }
            }

            // free the blob only after every add that referenced it has returned
            FwpmFreeMemory0(&mut (app_id as *mut core::ffi::c_void));

            if result.is_err() {
                for id in &ids {
                    let _ = FwpmFilterDeleteById0(self.engine, *id);
                }
                return result.map(|_| Vec::new());
            }
            Ok(ids)
        }
    }

    /// remove the filters backing a rule
    pub fn remove(&mut self, filter_ids: &[u64]) -> EngineResult<()> {
        // already gone is the outcome the caller wants, and a retry after a
        // partial failure meets the filters that did go
        const FILTER_NOT_FOUND: u32 = 0x8032_0003;
        unsafe {
            for id in filter_ids {
                // a delete that fails silently leaves the filter enforcing in
                // BFE while the rules file says otherwise; surface it so the
                // caller can report and retry instead of trusting a lie
                let rc = FwpmFilterDeleteById0(self.engine, *id);
                if !ok(rc) && rc != FILTER_NOT_FOUND {
                    return Err(EngineError::Os(format!(
                        "FwpmFilterDeleteById0({id}) failed: {rc:#x}"
                    )));
                }
            }
        }
        let before = self.rule_blocks.len();
        self.rule_blocks.retain(|id, _| !filter_ids.contains(id));
        if self.rule_blocks.len() != before {
            self.watch_blocks();
        }
        Ok(())
    }

    /// point the drop subscription at the current filter sets, subscribing for
    /// the first iris filter that can drop and unsubscribing after the last
    fn sync_events(&mut self) -> Result<(), String> {
        // net-event collection is an engine option, which cannot change inside
        // a transaction; commit syncs instead
        if self.before.is_some() {
            return Ok(());
        }
        let block: Vec<(u64, Direction)> = self
            .rule_blocks
            .iter()
            .map(|(id, direction)| (*id, *direction))
            .chain(self.lockdown_filters.iter().copied())
            .chain(self.feed_filters.iter().copied())
            .collect();
        if self.ask_filters.is_empty() && block.is_empty() {
            self.events = None;
        } else if self.events.is_some() {
            crate::netevent::set_filters(&self.ask_filters, &block);
        } else {
            self.events = Some(crate::netevent::NetEvents::subscribe(
                self.engine,
                &self.ask_filters,
                &block,
                self.denied_tx.clone(),
                self.blocked_tx.clone(),
            )?);
        }
        Ok(())
    }

    /// the blocked log is a record, so losing it never fails a rule change
    fn watch_blocks(&mut self) {
        if let Err(error) = self.sync_events() {
            tracing::warn!("blocked connections will not be logged: {error}");
        }
    }

    pub fn ask_mode_active(&self) -> bool {
        !self.ask_filters.is_empty()
    }

    /// permit the applications the user has already decided about, so switching
    /// ask mode on does not retroactively deny everything that was working.
    ///
    /// without this the catch-all would deny every app that predates ask mode,
    /// and the user would face a prompt for their whole machine at once. these
    /// filters are not stored rules: they are re-seeded from the app inventory
    /// on every start, and an explicit block rule still outranks them because
    /// its filter is heavier.
    pub fn trust_apps(&mut self, paths: &[String]) {
        let mut seeded = 0usize;
        for path in paths {
            for direction in [Direction::Outbound, Direction::Inbound] {
                match self.apply_weighted(
                    path,
                    direction,
                    RuleAction::Allow,
                    &RuleScope::default(),
                    &WEIGHT_SEEDED_TRUST,
                ) {
                    Ok(_) => seeded += 1,
                    // an app that has been uninstalled has nothing to permit
                    Err(EngineError::NotFound(_)) => {}
                    Err(error) => tracing::debug!(app = %path, "could not pre-trust: {error}"),
                }
            }
        }
        tracing::info!(
            seeded,
            offered = paths.len(),
            "pre-trusted already-accepted applications"
        );
    }

    /// switch ask-before-connect on or off.
    ///
    /// on: a catch-all block filter goes in underneath every per-app rule, so an
    /// application iris has no decision for is denied at the ALE layer instead of
    /// connecting first and being noticed after. loopback is exempt, and the
    /// per-app permit filters added by `apply` carry a heavier weight, so an
    /// allowed app still wins inside the sublayer.
    ///
    /// this is the piece that makes a decision arrive before the connection
    /// rather than after it.
    ///
    /// windows' own DNS and DHCP are permitted alongside it, in before the deny
    /// and out after it so neither is held during the switch. if they cannot be
    /// permitted the deny still goes in: ask mode stays closed, and says so.
    pub fn set_ask_mode(&mut self, enabled: bool) -> EngineResult<()> {
        if !enabled {
            let ids: Vec<u64> = self.ask_filters.iter().map(|(id, _)| *id).collect();
            self.remove(&ids)?;
            self.ask_filters.clear();
            self.replace_network_permits(Vec::new());
            // only now: a deny still in place needs the prompt source live
            self.watch_blocks();
            return Ok(());
        }
        // also when ask is already on, so permits an older run lacked go in
        if let Err(error) = self.permit_network() {
            tracing::error!("ask mode could not permit Windows DNS and DHCP: {error}");
        }
        if self.ask_mode_active() {
            return Ok(());
        }
        unsafe {
            const LAYERS: [(GUID, Direction); 4] = [
                (FWPM_LAYER_ALE_AUTH_CONNECT_V4, Direction::Outbound),
                (FWPM_LAYER_ALE_AUTH_CONNECT_V6, Direction::Outbound),
                (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, Direction::Inbound),
                (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, Direction::Inbound),
            ];
            let mut ids = Vec::with_capacity(LAYERS.len());
            for (layer, direction) in LAYERS {
                match self.add_catch_all(layer, ASK_LABEL, &WEIGHT_ASK_FALLBACK) {
                    Ok(id) => ids.push((id, direction)),
                    Err(error) => {
                        // never leave a half-installed default-deny in place: it
                        // would block one address family and not the other
                        for (id, _) in &ids {
                            let _ = FwpmFilterDeleteById0(self.engine, *id);
                        }
                        self.replace_network_permits(Vec::new());
                        return Err(error);
                    }
                }
            }

            // the prompt source has to be live before the deny takes effect, or
            // the first denied connection is silent
            self.ask_filters = ids;
            if let Err(error) = self.sync_events() {
                for (id, _) in std::mem::take(&mut self.ask_filters) {
                    let _ = FwpmFilterDeleteById0(self.engine, id);
                }
                self.replace_network_permits(Vec::new());
                return Err(EngineError::Os(error));
            }
        }
        Ok(())
    }

    /// try again to hear about denied connections when ask mode went on without
    /// that, as a new app would then be held with no prompt
    pub fn retry_prompts(&mut self) {
        if self.ask_mode_active() && self.events.is_none() {
            self.watch_blocks();
        }
    }

    /// ask mode is on without its DNS and DHCP permits, so both are held
    pub fn network_permits_missing(&self) -> bool {
        self.ask_mode_active() && !self.network_permitted
    }

    /// put a fresh set of DNS and DHCP permits in place of the current one, which
    /// stays if the new set cannot be added
    pub fn permit_network(&mut self) -> EngineResult<()> {
        let added = unsafe { self.add_network_permits() }?;
        self.replace_network_permits(added);
        Ok(())
    }

    /// add the whole set of permits, or none of it
    unsafe fn add_network_permits(&mut self) -> EngineResult<Vec<u64>> {
        let path = service_host_path()?;
        let file = wide(&path);
        let mut app_id: *mut FWP_BYTE_BLOB = ptr::null_mut();
        let rc = FwpmGetAppIdFromFileName0(PCWSTR(file.as_ptr()), &mut app_id);
        if !ok(rc) || app_id.is_null() {
            return Err(app_id_error(&path, rc));
        }
        let mut ids = Vec::with_capacity(NETWORK_PERMITS.len());
        let mut result = Ok(());
        for permit in &NETWORK_PERMITS {
            let added = ServiceMatch::new(permit.service).and_then(|mut service| {
                self.add_filter(
                    permit.layer,
                    NETWORK_LABEL,
                    &WEIGHT_NETWORK_PERMIT,
                    FWP_ACTION_PERMIT,
                    &mut permit.conditions(app_id, &mut service.0),
                )
            });
            match added {
                Ok(id) => ids.push(id),
                Err(error) => {
                    result = Err(error);
                    break;
                }
            }
        }
        // free the blob only after every add that referenced it has returned
        FwpmFreeMemory0(&mut (app_id as *mut core::ffi::c_void));
        if result.is_err() {
            for id in &ids {
                let _ = FwpmFilterDeleteById0(self.engine, *id);
            }
        }
        result.map(|()| ids)
    }

    /// put `added` in place of the current permits. one that will not go stays
    /// listed, so the next mode change tries again; until then it allows nothing
    /// that ask mode off would hold
    fn replace_network_permits(&mut self, added: Vec<u64>) {
        self.network_permitted = !added.is_empty();
        let old = std::mem::replace(&mut self.network_permits, added);
        if let Err(error) = self.remove(&old) {
            tracing::warn!("an ask-mode DNS or DHCP permit stayed behind: {error}");
            self.network_permits.extend(old);
        }
    }

    pub fn lockdown_active(&self) -> bool {
        !self.lockdown_filters.is_empty()
    }

    /// deny every non-loopback connection in both directions, above every rule
    pub fn set_lockdown(&mut self, enabled: bool) -> EngineResult<()> {
        if enabled == self.lockdown_active() {
            return Ok(());
        }
        if !enabled {
            let ids: Vec<u64> = self.lockdown_filters.iter().map(|(id, _)| *id).collect();
            self.remove(&ids)?;
            self.lockdown_filters.clear();
            self.watch_blocks();
            return Ok(());
        }
        let mut ids = Vec::with_capacity(4);
        for direction in [Direction::Outbound, Direction::Inbound] {
            for layer in Self::layers(direction) {
                match unsafe { self.add_catch_all(layer, LOCKDOWN_LABEL, &WEIGHT_LOCKDOWN) } {
                    Ok(id) => ids.push((id, direction)),
                    Err(error) => {
                        // a half lockdown would block one family and not the other
                        let added: Vec<u64> = ids.iter().map(|(id, _)| *id).collect();
                        let _ = self.remove(&added);
                        return Err(error);
                    }
                }
            }
        }
        self.lockdown_filters = ids;
        self.watch_blocks();
        Ok(())
    }

    /// replace the threat-feed blocks with `ranges`, for every app in both
    /// directions. the new filters go in before the old come out, so a refresh
    /// never opens a gap, and a failed add leaves the previous list enforcing
    pub fn set_feed_blocks(&mut self, ranges: &ThreatRanges) -> EngineResult<()> {
        let mut values = FeedValues::new(ranges);
        let families = values.conditions();
        let mut added = Vec::new();
        for direction in [Direction::Outbound, Direction::Inbound] {
            for (layer, mut conditions) in Self::layers(direction).into_iter().zip(families.clone()) {
                for chunk in conditions.chunks_mut(FEED_CONDITIONS_PER_FILTER) {
                    match unsafe { self.add_filter(layer, FEED_LABEL, &WEIGHT_THREAT_FEED, FWP_ACTION_BLOCK, chunk) } {
                        Ok(id) => added.push((id, direction)),
                        Err(error) => {
                            for (id, _) in &added {
                                let _ = unsafe { FwpmFilterDeleteById0(self.engine, *id) };
                            }
                            return Err(error);
                        }
                    }
                }
            }
        }
        let old: Vec<u64> = self.feed_filters.iter().map(|(id, _)| *id).collect();
        self.feed_filters = added;
        // the new list already enforces, so a stuck old filter only over-blocks
        // until the next start wipes it
        if let Err(error) = self.remove(&old) {
            tracing::warn!("an old threat-feed filter stayed behind: {error}");
        }
        self.watch_blocks();
        Ok(())
    }

    /// one persistent block of all non-loopback traffic at `layer`. persistent
    /// like the per-app rules so a reboot keeps failing closed until the engine
    /// starts, wipes by provider, and re-applies
    unsafe fn add_catch_all(
        &mut self,
        layer: GUID,
        label: &str,
        filter_weight: &u64,
    ) -> EngineResult<u64> {
        self.add_filter(layer, label, filter_weight, FWP_ACTION_BLOCK, &mut [non_loopback_condition()])
    }

    /// one persistent filter that takes `action` on traffic matching `conditions`
    unsafe fn add_filter(
        &mut self,
        layer: GUID,
        label: &str,
        filter_weight: &u64,
        action: FWP_ACTION_TYPE,
        conditions: &mut [FWPM_FILTER_CONDITION0],
    ) -> EngineResult<u64> {
        let mut name = wide(label);
        let mut filter: FWPM_FILTER0 = std::mem::zeroed();
        filter.displayData = FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_mut_ptr()),
            description: PWSTR(name.as_mut_ptr()),
        };
        filter.providerKey = &IRIS_PROVIDER as *const _ as *mut _;
        filter.layerKey = layer;
        filter.subLayerKey = IRIS_SUBLAYER;
        filter.weight = weight(filter_weight);
        filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
        filter.numFilterConditions = conditions.len() as u32;
        filter.filterCondition = conditions.as_mut_ptr();
        filter.action = FWPM_ACTION0 {
            r#type: action,
            Anonymous: std::mem::zeroed(),
        };
        let mut id: u64 = 0;
        let rc = FwpmFilterAdd0(self.engine, &filter, None, Some(&mut id));
        if ok(rc) {
            Ok(id)
        } else {
            Err(EngineError::Os(format!("could not add {label} filter: {rc:#x}")))
        }
    }

    /// the stream of connections ask mode denied, taken once by the service
    pub fn take_denied_receiver(
        &mut self,
    ) -> Option<std::sync::mpsc::Receiver<crate::netevent::DeniedConnection>> {
        self.denied.take()
    }

    /// the stream of every drop by an iris filter, taken once by the service
    pub fn take_blocked_receiver(
        &mut self,
    ) -> Option<std::sync::mpsc::Receiver<crate::netevent::DeniedConnection>> {
        self.blocked.take()
    }
}

/// the weight of a user's rule. WFP documents no order for equal weights, so
/// between two rules of the same kind the block is made one heavier.
/// `iris_core::conflict` reports conflicts by this same order
fn rule_weight(action: RuleAction, scope: &RuleScope) -> u64 {
    let kind = if scope.is_whole_app() { WEIGHT_APP_RULE } else { WEIGHT_SCOPED_RULE };
    kind + u64::from(action == RuleAction::Block)
}

/// an explicit filter weight. BFE takes a UINT64 as-is, which is what lets a
/// per-app decision outrank the ask-mode catch-all in the same sublayer. the
/// value is passed by pointer, so `value` must outlive the FwpmFilterAdd0 call.
fn weight(value: &u64) -> FWP_VALUE0 {
    FWP_VALUE0 {
        r#type: FWP_UINT64,
        Anonymous: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_VALUE0_0 {
            uint64: value as *const u64 as *mut u64,
        },
    }
}

fn app_id_error(path: &str, code: u32) -> EngineError {
    let message = format!("app id for {path}: {code:#x}");
    if code == ERROR_FILE_NOT_FOUND.0 || code == ERROR_PATH_NOT_FOUND.0 {
        EngineError::NotFound(message)
    } else {
        EngineError::Os(message)
    }
}

/// the windows service host, which runs the DNS and DHCP clients. the folder
/// comes from the system itself: an environment variable can be changed, and
/// would let another program take the permits
fn service_host_path() -> EngineResult<String> {
    let mut buffer = [0u16; 260];
    let len = unsafe { GetSystemDirectoryW(Some(&mut buffer)) } as usize;
    // zero is a failure, and more than the buffer is the length it wanted
    match buffer.get(..len) {
        Some(folder) if len > 0 => Ok(format!("{}\\svchost.exe", String::from_utf16_lossy(folder))),
        _ => Err(EngineError::Os("could not find the Windows system folder".into())),
    }
}

fn app_condition(app_id: *mut FWP_BYTE_BLOB) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_ALE_APP_ID,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_BYTE_BLOB_TYPE,
            Anonymous: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                byteBlob: app_id,
            },
        },
    }
}

fn service_condition(service: *mut FWP_BYTE_BLOB) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_ALE_USER_ID,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_SECURITY_DESCRIPTOR_TYPE,
            Anonymous: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                sd: service,
            },
        },
    }
}

fn port_condition(field: GUID, port: u16) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT16,
            Anonymous: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                uint16: port,
            },
        },
    }
}

fn protocol_condition(protocol: Protocol) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_PROTOCOL,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                uint8: match protocol {
                    Protocol::Tcp => 6,
                    Protocol::Udp => 17,
                },
            },
        },
    }
}

/// owned storage for the condition values WFP takes by pointer
#[derive(Default)]
struct ScopeValues {
    v4: FWP_V4_ADDR_AND_MASK,
    v6: FWP_V6_ADDR_AND_MASK,
    ports: FWP_RANGE0,
}

/// the remote address, port, and protocol conditions a scope adds. the values
/// are written into `values`, which must outlive the filter add
fn scope_conditions(scope: &RuleScope, values: &mut ScopeValues) -> Vec<FWPM_FILTER_CONDITION0> {
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWP_CONDITION_VALUE0_0 as Value, FWP_VALUE0_0,
    };

    let mut conditions = Vec::new();
    if let Some(remote) = scope.remote {
        let value = match remote.addr {
            IpAddr::V4(addr) => {
                // wfp takes ipv4 condition values in host byte order
                values.v4 = FWP_V4_ADDR_AND_MASK {
                    addr: u32::from(addr),
                    mask: iris_core::rule::v4_mask(remote.prefix),
                };
                FWP_CONDITION_VALUE0 {
                    r#type: FWP_V4_ADDR_MASK,
                    Anonymous: Value { v4AddrMask: &mut values.v4 },
                }
            }
            IpAddr::V6(addr) => {
                values.v6 = FWP_V6_ADDR_AND_MASK {
                    addr: addr.octets(),
                    prefixLength: remote.prefix.min(128),
                };
                FWP_CONDITION_VALUE0 {
                    r#type: FWP_V6_ADDR_MASK,
                    Anonymous: Value { v6AddrMask: &mut values.v6 },
                }
            }
        };
        conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: value,
        });
    }
    if let Some(ports) = scope.ports {
        let condition = if ports.start == ports.end {
            port_condition(FWPM_CONDITION_IP_REMOTE_PORT, ports.start)
        } else {
            let bound = |port: u16| FWP_VALUE0 {
                r#type: FWP_UINT16,
                Anonymous: FWP_VALUE0_0 { uint16: port },
            };
            values.ports = FWP_RANGE0 {
                valueLow: bound(ports.start),
                valueHigh: bound(ports.end),
            };
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_RANGE,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_RANGE_TYPE,
                    Anonymous: Value { rangeValue: &mut values.ports },
                },
            }
        };
        conditions.push(condition);
    }
    if let Some(protocol) = scope.protocol {
        conditions.push(protocol_condition(protocol));
    }
    conditions
}

/// owned range values behind the threat-feed conditions, which WFP takes by
/// pointer: everything is allocated up front and never grows afterwards, so
/// the pointers stay valid until the struct drops after the adds
struct FeedValues {
    v4: Vec<FWP_RANGE0>,
    v6_bounds: Vec<[FWP_BYTE_ARRAY16; 2]>,
    v6: Vec<FWP_RANGE0>,
}

impl FeedValues {
    fn new(ranges: &ThreatRanges) -> FeedValues {
        use windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_VALUE0_0;
        // wfp takes ipv4 condition values in host byte order
        let v4_bound = |address: u32| FWP_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_VALUE0_0 { uint32: address },
        };
        let v4 = ranges
            .v4()
            .iter()
            .map(|(low, high)| FWP_RANGE0 { valueLow: v4_bound(*low), valueHigh: v4_bound(*high) })
            .collect();
        let mut v6_bounds: Vec<[FWP_BYTE_ARRAY16; 2]> = ranges
            .v6()
            .iter()
            .map(|(low, high)| {
                [FWP_BYTE_ARRAY16 { byteArray16: low.to_be_bytes() }, FWP_BYTE_ARRAY16 { byteArray16: high.to_be_bytes() }]
            })
            .collect();
        let v6_bound = |address: &mut FWP_BYTE_ARRAY16| FWP_VALUE0 {
            r#type: FWP_BYTE_ARRAY16_TYPE,
            Anonymous: FWP_VALUE0_0 { byteArray16: address },
        };
        let v6 = v6_bounds
            .iter_mut()
            .map(|[low, high]| FWP_RANGE0 { valueLow: v6_bound(low), valueHigh: v6_bound(high) })
            .collect();
        FeedValues { v4, v6_bounds, v6 }
    }

    /// one remote-address range condition per entry, [v4, v6]
    fn conditions(&mut self) -> [Vec<FWPM_FILTER_CONDITION0>; 2] {
        use windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0;
        let condition = |range: &mut FWP_RANGE0| FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_RANGE,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_RANGE_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 { rangeValue: range },
            },
        };
        debug_assert_eq!(self.v6.len(), self.v6_bounds.len());
        [self.v4.iter_mut().map(condition).collect(), self.v6.iter_mut().map(condition).collect()]
    }
}

fn non_loopback_condition() -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_FLAGS,
        matchType: FWP_MATCH_FLAGS_NONE_SET,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
            },
        },
    }
}

impl Drop for Wfp {
    fn drop(&mut self) {
        // unsubscribe while the engine handle is still valid
        self.events.take();
        unsafe {
            let _ = FwpmEngineClose0(self.engine);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires an installed engine and WFP read access"]
    fn live_iris_sublayer() {
        use windows::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmSubLayerGetByKey0;
        // Wfp::open creates missing objects, which would invalidate this check.
        unsafe {
            let mut engine = HANDLE::default();
            assert_eq!(FwpmEngineOpen0(None, RPC_C_AUTHN_WINNT, None, None, &mut engine), 0);
            let mut layer = ptr::null_mut();
            let rc = FwpmSubLayerGetByKey0(engine, &IRIS_SUBLAYER, &mut layer);
            let _ = FwpmEngineClose0(engine);
            assert_eq!(rc, 0);
            let provider = (*layer).providerKey.as_ref().copied();
            FwpmFreeMemory0((&raw mut layer).cast());
            assert_eq!(provider, Some(IRIS_PROVIDER));
        }
    }

    #[test]
    fn block_exception_matches_only_non_loopback_traffic() {
        let condition = non_loopback_condition();
        assert_eq!(condition.fieldKey, FWPM_CONDITION_FLAGS);
        assert_eq!(condition.matchType, FWP_MATCH_FLAGS_NONE_SET);
        assert_eq!(condition.conditionValue.r#type, FWP_UINT32);
        unsafe {
            assert_eq!(
                condition.conditionValue.Anonymous.uint32,
                FWP_CONDITION_FLAG_IS_LOOPBACK
            );
        }
    }

    /// read a weight back out the way BFE would, so the test checks the value
    /// actually handed to WFP rather than the constant next to it
    fn weight_value(value: &FWP_VALUE0) -> u64 {
        assert_eq!(value.r#type, FWP_UINT64);
        unsafe { *value.Anonymous.uint64 }
    }

    #[test]
    fn a_block_rule_outranks_a_grandfathered_permit_which_outranks_the_deny() {
        // the ordering that keeps ask mode safe to switch on: apps the user had
        // already accepted keep working, but an explicit block still wins, and
        // anything with no decision at all falls through to the catch-all
        let rule = weight_value(&weight(&WEIGHT_APP_RULE));
        let seeded = weight_value(&weight(&WEIGHT_SEEDED_TRUST));
        let fallback = weight_value(&weight(&WEIGHT_ASK_FALLBACK));
        assert!(
            rule > seeded,
            "a user rule {rule} must outweigh seeded trust {seeded}"
        );
        assert!(
            seeded > fallback,
            "seeded trust {seeded} must outweigh the catch-all {fallback}"
        );
    }

    #[test]
    fn a_per_app_decision_outranks_the_ask_mode_catch_all() {
        // WFP evaluates a sublayer's filters from heaviest to lightest and stops
        // at the first permit or block, so an allowed app only survives ask mode
        // if its own filter is heavier than the default deny
        let app = weight_value(&weight(&WEIGHT_APP_RULE));
        let fallback = weight_value(&weight(&WEIGHT_ASK_FALLBACK));
        assert!(
            app > fallback,
            "app rule {app} must outweigh ask mode {fallback}"
        );
    }

    #[test]
    fn every_pair_of_disagreeing_rules_has_a_certain_winner() {
        let whole = RuleScope::default();
        let scoped = RuleScope { ports: iris_core::PortRange::parse("443"), ..whole };
        let order = [
            WEIGHT_LOCKDOWN,
            WEIGHT_THREAT_FEED,
            rule_weight(RuleAction::Block, &scoped),
            rule_weight(RuleAction::Allow, &scoped),
            rule_weight(RuleAction::Block, &whole),
            rule_weight(RuleAction::Allow, &whole),
            WEIGHT_SEEDED_TRUST,
        ]
        .map(|value| weight_value(&weight(&value)));
        assert!(order.is_sorted_by(|above, below| above > below), "{order:x?}");
    }

    #[test]
    fn scope_conditions_carry_host_order_masks_ranges_and_protocols() {
        let scope = RuleScope {
            remote: iris_core::Cidr::parse("10.0.0.0/8"),
            ports: iris_core::PortRange::parse("8000-8100"),
            protocol: Some(Protocol::Udp),
        };
        let mut values = ScopeValues::default();
        let conditions = scope_conditions(&scope, &mut values);
        assert_eq!(conditions.len(), 3);
        assert_eq!(conditions[0].fieldKey, FWPM_CONDITION_IP_REMOTE_ADDRESS);
        assert_eq!((values.v4.addr, values.v4.mask), (0x0A00_0000, 0xFF00_0000));
        assert_eq!(conditions[1].matchType, FWP_MATCH_RANGE);
        unsafe {
            assert_eq!(values.ports.valueLow.Anonymous.uint16, 8000);
            assert_eq!(values.ports.valueHigh.Anonymous.uint16, 8100);
            assert_eq!(conditions[2].conditionValue.Anonymous.uint8, 17);
        }
        let everything = RuleScope {
            remote: iris_core::Cidr::parse("0.0.0.0/0"),
            ..RuleScope::default()
        };
        scope_conditions(&everything, &mut values);
        assert_eq!(values.v4.mask, 0);
        assert!(scope_conditions(&RuleScope::default(), &mut values).is_empty());
    }

    #[test]
    fn threat_feeds_outrank_user_rules_but_not_lockdown() {
        const {
            assert!(WEIGHT_THREAT_FEED > WEIGHT_SCOPED_RULE && WEIGHT_THREAT_FEED > WEIGHT_APP_RULE);
            assert!(WEIGHT_LOCKDOWN > WEIGHT_THREAT_FEED);
        }
    }

    #[test]
    fn feed_ranges_become_few_range_conditions_with_host_order_bounds() {
        let entries: String = (0..2500u32)
            .map(|n| format!("{}\n", std::net::Ipv4Addr::from(0x0B00_0000 + n * 2)))
            .chain(["2001:db8::1\n".to_string(), "2001:db8::2\n".to_string()])
            .collect();
        let ranges = ThreatRanges::from_cidrs(&iris_core::parse_feed(&entries).unwrap());
        let mut values = FeedValues::new(&ranges);
        let [v4, v6] = values.conditions();
        assert_eq!((v4.len(), v6.len()), (2500, 1));
        // three filters per v4 layer, one per v6 layer, not one per address
        assert_eq!(v4.chunks(FEED_CONDITIONS_PER_FILTER).count(), 3);
        let first = v4[0];
        assert_eq!(first.fieldKey, FWPM_CONDITION_IP_REMOTE_ADDRESS);
        assert_eq!(first.matchType, FWP_MATCH_RANGE);
        unsafe {
            let range = &*first.conditionValue.Anonymous.rangeValue;
            assert_eq!(range.valueLow.r#type, FWP_UINT32);
            assert_eq!((range.valueLow.Anonymous.uint32, range.valueHigh.Anonymous.uint32), (0x0B00_0000, 0x0B00_0000));
            let range = &*v6[0].conditionValue.Anonymous.rangeValue;
            assert_eq!(range.valueLow.r#type, FWP_BYTE_ARRAY16_TYPE);
            assert_eq!((*range.valueHigh.Anonymous.byteArray16).byteArray16[15], 2);
        }
    }

    #[test]
    fn network_permits_beat_only_the_ask_mode_catch_all() {
        const {
            assert!(WEIGHT_NETWORK_PERMIT > WEIGHT_ASK_FALLBACK);
            assert!(WEIGHT_NETWORK_PERMIT < WEIGHT_SEEDED_TRUST);
            assert!(WEIGHT_NETWORK_PERMIT < WEIGHT_APP_RULE);
            assert!(WEIGHT_NETWORK_PERMIT < WEIGHT_SCOPED_RULE);
            assert!(WEIGHT_NETWORK_PERMIT < WEIGHT_THREAT_FEED);
            // lockdown keeps ask mode, permits included, underneath it
            assert!(WEIGHT_NETWORK_PERMIT < WEIGHT_LOCKDOWN);
        }
    }

    #[test]
    fn network_permits_are_labelled_apart_from_the_catch_alls() {
        // adopted under a catch-all's label, a permit would count as a deny and
        // keep the mode reported as on
        assert!(![ASK_LABEL, LOCKDOWN_LABEL, FEED_LABEL].contains(&NETWORK_LABEL));
    }

    #[test]
    fn network_permits_cover_dns_out_and_dhcp_both_ways() {
        let permits: Vec<_> =
            NETWORK_PERMITS.iter().map(|p| (p.service, p.layer, p.protocol, p.local, p.remote)).collect();
        assert_eq!(
            permits,
            [
                (DNS_CLIENT_SID, FWPM_LAYER_ALE_AUTH_CONNECT_V4, Protocol::Udp, None, 53),
                (DNS_CLIENT_SID, FWPM_LAYER_ALE_AUTH_CONNECT_V4, Protocol::Tcp, None, 53),
                (DNS_CLIENT_SID, FWPM_LAYER_ALE_AUTH_CONNECT_V6, Protocol::Udp, None, 53),
                (DNS_CLIENT_SID, FWPM_LAYER_ALE_AUTH_CONNECT_V6, Protocol::Tcp, None, 53),
                (DHCP_CLIENT_SID, FWPM_LAYER_ALE_AUTH_CONNECT_V4, Protocol::Udp, Some(68), 67),
                (DHCP_CLIENT_SID, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, Protocol::Udp, Some(68), 67),
                (DHCP_CLIENT_SID, FWPM_LAYER_ALE_AUTH_CONNECT_V6, Protocol::Udp, Some(546), 547),
                (DHCP_CLIENT_SID, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, Protocol::Udp, Some(546), 547),
            ]
        );
    }

    #[test]
    fn every_network_permit_is_limited_to_one_app_service_protocol_and_port() {
        // without the app and service conditions any program could reach port 53
        let mut blob = FWP_BYTE_BLOB::default();
        let mut service = FWP_BYTE_BLOB::default();
        for permit in &NETWORK_PERMITS {
            let conditions = permit.conditions(&mut blob, &mut service);
            let find = |field: GUID| {
                let mut found = conditions.iter().filter(|c| c.fieldKey == field);
                let condition = found.next();
                assert!(found.next().is_none(), "conditions on one field are ORed");
                condition.inspect(|c| assert_eq!(c.matchType, FWP_MATCH_EQUAL))
            };
            let protocol = if permit.protocol == Protocol::Tcp { 6 } else { 17 };
            unsafe {
                let app = find(FWPM_CONDITION_ALE_APP_ID).unwrap();
                assert_eq!(app.conditionValue.Anonymous.byteBlob, &raw mut blob);
                let user = find(FWPM_CONDITION_ALE_USER_ID).unwrap();
                assert_eq!(user.conditionValue.r#type, FWP_SECURITY_DESCRIPTOR_TYPE);
                assert_eq!(user.conditionValue.Anonymous.sd, &raw mut service);
                let found = find(FWPM_CONDITION_IP_PROTOCOL).unwrap();
                assert_eq!(found.conditionValue.Anonymous.uint8, protocol);
                let remote = find(FWPM_CONDITION_IP_REMOTE_PORT).unwrap();
                assert_eq!(remote.conditionValue.Anonymous.uint16, permit.remote);
                let local = find(FWPM_CONDITION_IP_LOCAL_PORT).map(|c| c.conditionValue.Anonymous.uint16);
                assert_eq!(local, permit.local);
            }
            assert_eq!(conditions.len(), 4 + usize::from(permit.local.is_some()));
        }
    }

    #[test]
    fn the_service_sids_are_the_ones_windows_gives_the_services() {
        use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
        use windows::Win32::Security::{LookupAccountNameW, PSID, SID_NAME_USE};
        for (name, expected) in [("Dnscache", DNS_CLIENT_SID), ("Dhcp", DHCP_CLIENT_SID)] {
            let account = wide(&format!("NT SERVICE\\{name}"));
            let (mut sid, mut domain) = ([0u32; 17], [0u16; 256]);
            let (mut sid_size, mut domain_size) = (size_of_val(&sid) as u32, domain.len() as u32);
            let mut kind = SID_NAME_USE::default();
            let mut text = PWSTR::null();
            unsafe {
                LookupAccountNameW(
                    None,
                    PCWSTR(account.as_ptr()),
                    Some(PSID(sid.as_mut_ptr().cast())),
                    &mut sid_size,
                    Some(PWSTR(domain.as_mut_ptr())),
                    &mut domain_size,
                    &mut kind,
                )
                .unwrap();
                ConvertSidToStringSidW(PSID(sid.as_mut_ptr().cast()), &mut text).unwrap();
                assert_eq!(text.to_string().unwrap(), expected, "{name}");
                let _ = LocalFree(Some(HLOCAL(text.0.cast())));
            }
        }
    }

    /// windows' own access check: would a program running as `sid` alone be
    /// given the right WFP asks for when it evaluates the condition?
    fn may_match(service: &ServiceMatch, sid: &str) -> bool {
        use windows::Win32::Foundation::LUID;
        use windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_ACTRL_MATCH_FILTER;
        use windows::Win32::Security::Authorization::{
            AuthzAccessCheck, AuthzFreeContext, AuthzFreeResourceManager, AuthzInitializeContextFromSid,
            AuthzInitializeResourceManager, ConvertStringSidToSidW, AUTHZ_ACCESS_CHECK_FLAGS, AUTHZ_ACCESS_REPLY,
            AUTHZ_ACCESS_REQUEST, AUTHZ_CLIENT_CONTEXT_HANDLE, AUTHZ_RESOURCE_MANAGER_HANDLE,
            AUTHZ_RM_FLAG_NO_AUDIT, AUTHZ_SKIP_TOKEN_GROUPS,
        };
        use windows::Win32::Security::PSID;
        let text = wide(sid);
        let mut principal = PSID::default();
        let mut manager = AUTHZ_RESOURCE_MANAGER_HANDLE::default();
        let mut client = AUTHZ_CLIENT_CONTEXT_HANDLE::default();
        let request = AUTHZ_ACCESS_REQUEST { DesiredAccess: FWP_ACTRL_MATCH_FILTER, ..Default::default() };
        let (mut granted, mut error) = (0u32, 0u32);
        let mut reply = AUTHZ_ACCESS_REPLY {
            ResultListLength: 1,
            GrantedAccessMask: &mut granted,
            SaclEvaluationResults: ptr::null_mut(),
            Error: &mut error,
        };
        unsafe {
            ConvertStringSidToSidW(PCWSTR(text.as_ptr()), &mut principal).unwrap();
            AuthzInitializeResourceManager(AUTHZ_RM_FLAG_NO_AUDIT.0, None, None, None, PCWSTR::null(), &mut manager)
                .unwrap();
            AuthzInitializeContextFromSid(
                AUTHZ_SKIP_TOKEN_GROUPS,
                principal,
                manager,
                None,
                LUID::default(),
                None,
                &mut client,
            )
            .unwrap();
            let descriptor = PSECURITY_DESCRIPTOR(service.0.data.cast());
            AuthzAccessCheck(AUTHZ_ACCESS_CHECK_FLAGS(0), client, &request, None, descriptor, None, &mut reply, None)
                .unwrap();
            let _ = AuthzFreeContext(client);
            let _ = AuthzFreeResourceManager(manager);
            let _ = LocalFree(Some(HLOCAL(principal.0)));
        }
        error == 0 && granted == FWP_ACTRL_MATCH_FILTER
    }

    #[test]
    fn only_the_named_service_passes_a_permits_security_descriptor() {
        use windows::Win32::Security::{GetSecurityDescriptorLength, IsValidSecurityDescriptor};
        for (own, other) in [(DNS_CLIENT_SID, DHCP_CLIENT_SID), (DHCP_CLIENT_SID, DNS_CLIENT_SID)] {
            let service = ServiceMatch::new(own).unwrap();
            let descriptor = PSECURITY_DESCRIPTOR(service.0.data.cast());
            unsafe {
                assert!(IsValidSecurityDescriptor(descriptor).as_bool());
                assert_eq!(service.0.size, GetSecurityDescriptorLength(descriptor));
            }
            assert!(may_match(&service, own));
            // the other service, a signed-in user, everyone, authenticated
            // users, administrators, and the accounts services run under
            let user = "S-1-5-21-1004336348-1177238915-682003330-1001";
            for sid in [other, user, "S-1-1-0", "S-1-5-11", "S-1-5-32-544", "S-1-5-18", "S-1-5-19", "S-1-5-20"] {
                assert!(!may_match(&service, sid), "{sid} passed as {own}");
            }
        }
    }

    #[test]
    fn a_bad_service_sid_is_an_error_rather_than_an_open_permit() {
        assert!(ServiceMatch::new("").is_err());
        assert!(ServiceMatch::new("S-1-not-a-sid").is_err());
    }

    #[test]
    fn the_service_host_is_the_one_in_system32() {
        let path = service_host_path().unwrap();
        assert!(path.to_lowercase().ends_with("\\system32\\svchost.exe"), "{path}");
        assert!(std::path::Path::new(&path).is_file(), "{path}");
    }

    #[test]
    fn the_ask_mode_weight_survives_the_round_trip_into_wfp() {
        assert_eq!(
            weight_value(&weight(&WEIGHT_ASK_FALLBACK)),
            WEIGHT_ASK_FALLBACK
        );
    }

    #[test]
    fn defers_only_missing_application_paths() {
        assert!(matches!(
            app_id_error("c:\\gone.exe", ERROR_FILE_NOT_FOUND.0),
            EngineError::NotFound(_)
        ));
        assert!(matches!(
            app_id_error("c:\\gone\\app.exe", ERROR_PATH_NOT_FOUND.0),
            EngineError::NotFound(_)
        ));
        assert!(matches!(
            app_id_error("c:\\private\\app.exe", 5),
            EngineError::Os(_)
        ));
    }
}
