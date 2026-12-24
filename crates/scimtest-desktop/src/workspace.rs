mod account;
mod backups;
mod connection;
mod dismissal;
mod editor;
mod environment;
mod faults;
mod lab;
mod lifecycle;
mod oidc;
mod palette;
mod phase2;
mod phase3;
mod phase4;
mod resilience;
mod rows;
mod saml;
mod scim;
mod table;
#[cfg(test)]
mod tests;
mod tools;
mod traffic;
pub(crate) mod view;
mod workbench;

use std::{collections::BTreeSet, future::Future, sync::Arc};

use rune::{TextEdit, Tx};
use scimtest_core::{Error, Store, configuration::GlobalConfigPatch, model::*};

pub use view::view;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Tab {
    Users,
    Groups,
    Environments,
    Oidc,
    Saml,
    Traffic,
    Resilience,
    Lifecycle,
    Lab,
    Breakpoints,
    MockScim,
    ReverseRp,
    Protocols,
    Ldap,
    Assurance,
    AgentBridge,
}

/// Top-level mode selected on the sidebar icon rail.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum SidebarMode {
    #[default]
    Directory,
    Protocols,
    Debug,
    Assurance,
    Environments,
}

impl SidebarMode {
    pub(super) fn for_tab(tab: Tab) -> Option<Self> {
        match tab {
            Tab::Users | Tab::Groups | Tab::Lifecycle => Some(Self::Directory),
            Tab::Oidc | Tab::Saml | Tab::Protocols | Tab::MockScim | Tab::Ldap | Tab::ReverseRp => {
                Some(Self::Protocols)
            }
            Tab::Traffic | Tab::Resilience | Tab::Breakpoints | Tab::Lab => Some(Self::Debug),
            Tab::Assurance => Some(Self::Assurance),
            Tab::Environments => Some(Self::Environments),
            Tab::AgentBridge => None,
        }
    }

    fn memory_slot(self) -> Option<usize> {
        match self {
            Self::Directory => Some(0),
            Self::Protocols => Some(1),
            Self::Debug => Some(2),
            Self::Assurance => Some(3),
            Self::Environments => None,
        }
    }
}

/// Full-pane in-shell workspace panels (rendered inside `.workspace-panel`, not as modals).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WorkspacePanel {
    EnvironmentSetup,
    BulkTools,
    ResourceHistory,
    SyncTrace,
    OidcPlayground,
    ProtocolDocument,
    ScimImportDiff,
}

pub enum Editor {
    Lifecycle(Box<lifecycle::Form>),
    Environment {
        id: Option<String>,
        name: TextEdit,
        slug: TextEdit,
        settings: Box<environment::EnvironmentForm>,
    },
    User {
        id: Option<String>,
        fields: Box<[TextEdit; 9]>,
        active: bool,
        manager: String,
        original_manager: String,
        attributes: TextEdit,
    },
    Group {
        id: Option<String>,
        name: TextEdit,
        search: TextEdit,
        members: Vec<String>,
    },
    Delete {
        target: DeleteTarget,
        id: String,
        name: String,
    },
    Tools {
        count: TextEdit,
        domain: TextEdit,
    },
    Idp {
        pairing: TextEdit,
        pairing_status: String,
        base_url: TextEdit,
        trust_proxy: bool,
    },
    ConfirmTool {
        action: &'static str,
    },
    History {
        noun: &'static str,
        name: String,
        entries: Vec<OperationLog>,
        expanded: BTreeSet<usize>,
    },
    BulkDelete {
        target: DeleteTarget,
        ids: Vec<String>,
    },
    RestoreBackup {
        backup: Box<scimtest_core::backup::StateBackup>,
    },
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum DeleteTarget {
    Environment,
    User,
    Group,
}

/// A change to the workspace made on the UI thread; true when it changed what shows.
pub type Update = Box<dyn FnOnce(&mut Workspace, &mut Tx) -> bool + Send>;

/// Hands background results to the UI thread: the app's handle while it runs, or a channel
/// a test drains.
#[derive(Clone)]
pub struct Lander(Arc<dyn Fn(Update) + Send + Sync>);

impl Lander {
    pub fn new(land: impl Fn(Update) + Send + Sync + 'static) -> Self {
        Self(Arc::new(land))
    }

    pub fn send(&self, update: impl FnOnce(&mut Workspace, &mut Tx) -> bool + Send + 'static) {
        (self.0)(Box::new(update));
    }
}

/// What the workspace needs from the process that hosts it.
pub struct Services {
    pub store: Store,
    pub identity: scimtest_core::oidc::Identity,
    pub scim: scimtest_core::scim::Service,
    pub tunnel: scimtest_core::tunnel::Service,
    pub executor: tokio::runtime::Handle,
    pub api_url: String,
    pub updates: crate::updates::Controller,
    pub lander: Lander,
    pub shell: Option<crate::Shell>,
    pub preferences_path: Option<std::path::PathBuf>,
}

pub struct Workspace {
    pub(crate) lander: Lander,
    pub(crate) shell: Option<crate::Shell>,
    pub(crate) updates: crate::updates::Controller,
    store: Store,
    identity: scimtest_core::oidc::Identity,
    scim_service: scimtest_core::scim::Service,
    tunnel_service: scimtest_core::tunnel::Service,
    tunnel_snapshot: scimtest_core::tunnel::Snapshot,
    account_open: bool,
    account_busy: bool,
    scim_view: scim::Inspector,
    scim_refresh_pending: bool,
    scim_refreshing: bool,
    identity_refresh_pending: bool,
    identity_refreshing: bool,
    executor: tokio::runtime::Handle,
    oidc: oidc::Inspector,
    saml: saml::Inspector,
    traffic: traffic::Inspector,
    resilience: resilience::Inspector,
    lifecycle: lifecycle::Inspector,
    directories: Vec<Directory>,
    selected: Option<String>,
    tab: Tab,
    pub(crate) sidebar_mode: SidebarMode,
    sidebar_last_tab: [Option<Tab>; 4],
    panel: Option<WorkspacePanel>,
    editor: Option<Editor>,
    editor_dirty: bool,
    discarding: bool,
    busy: bool,
    message: String,
    failed: bool,
    flash_dismissed_text: Option<String>,
    pub(crate) update_popover_open: bool,
    api_url: String,
    search: TextEdit,
    status_filter: &'static str,
    selected_rows: BTreeSet<String>,
    page: usize,
    page_size: usize,
    sort_descending: bool,
    disclosures: BTreeSet<&'static str>,
    /// The dropdown menu that is open, by key.
    pub(crate) open_menu: Option<String>,
    /// Edits land here when a field's editor closed before its handler ran.
    scratch: TextEdit,
    app_icon: Option<rune::Image>,
    preferences_path: Option<std::path::PathBuf>,
    pub(crate) settings_open: bool,
    pub(crate) surface_style: crate::theme::SurfaceStyle,
    pub(crate) color_scheme: rune::ColorScheme,
    pub(crate) theme_preset: crate::theme::ThemePreset,
    pub(crate) tint_with_theme: bool,
    pub(crate) palette_open: bool,
    palette_query: TextEdit,
    pub(crate) palette_selected: usize,
    lab: lab::LabState,
    protocol_doc: Option<workbench::ProtocolDocument>,
    scim_diff: Option<workbench::ScimDiffState>,
    oidc_refresh_diff: Option<rune_kit::diff::DiffState>,
    last_secret_copy: Option<rune::SecretCopy>,
    breakpoints: phase2::BreakpointsState,
    mock_scim: phase2::MockScimState,
    reverse_rp: phase2::ReverseRpState,
    protocols: phase3::ProtocolsState,
    ldap_ui: phase3::LdapUiState,
    assurance: phase4::AssuranceState,
    agent_bridge: phase4::AgentBridgeUiState,
}

fn edit(value: &str) -> TextEdit {
    TextEdit::new(value)
}

impl Workspace {
    pub fn new(services: Services) -> Self {
        let Services {
            store,
            identity,
            scim,
            tunnel,
            executor,
            api_url,
            updates,
            lander,
            shell,
            preferences_path,
        } = services;
        let tunnel_snapshot =
            tunnel
                .snapshot()
                .unwrap_or_else(|error| scimtest_core::tunnel::Snapshot {
                    error: error.to_string(),
                    ..Default::default()
                });
        let (directories, failure) = match store.snapshot() {
            Ok(directories) => (directories, None),
            Err(error) => (Vec::new(), Some(error.to_string())),
        };
        let selected = directories
            .first()
            .map(|directory| directory.environment.id.clone());
        let preferences = preferences_path
            .as_deref()
            .map(crate::theme::AppearancePreferences::load)
            .unwrap_or_default();
        let mut view = Self {
            lander,
            shell,
            updates,
            store,
            identity,
            scim_service: scim,
            tunnel_service: tunnel,
            tunnel_snapshot,
            account_open: false,
            account_busy: false,
            scim_view: scim::Inspector::default(),
            scim_refresh_pending: false,
            scim_refreshing: false,
            identity_refresh_pending: false,
            identity_refreshing: false,
            executor,
            oidc: oidc::Inspector::default(),
            saml: saml::Inspector::default(),
            traffic: traffic::Inspector::default(),
            resilience: resilience::Inspector::default(),
            lifecycle: lifecycle::Inspector::default(),
            directories,
            selected,
            tab: Tab::Users,
            sidebar_mode: SidebarMode::Directory,
            sidebar_last_tab: [None; 4],
            panel: None,
            editor: None,
            editor_dirty: false,
            discarding: false,
            busy: false,
            message: String::new(),
            failed: false,
            flash_dismissed_text: None,
            update_popover_open: false,
            api_url,
            search: TextEdit::new(""),
            status_filter: "All",
            selected_rows: BTreeSet::new(),
            page: 0,
            page_size: 15,
            sort_descending: false,
            disclosures: BTreeSet::new(),
            open_menu: None,
            scratch: TextEdit::new(""),
            app_icon: None,
            preferences_path,
            settings_open: false,
            surface_style: preferences.surface,
            color_scheme: preferences.color_scheme,
            theme_preset: preferences.theme,
            tint_with_theme: preferences.tint_with_theme,
            palette_open: false,
            palette_query: TextEdit::new(""),
            palette_selected: 0,
            lab: lab::LabState::default(),
            protocol_doc: None,
            scim_diff: None,
            oidc_refresh_diff: None,
            last_secret_copy: None,
            breakpoints: phase2::BreakpointsState::default(),
            mock_scim: phase2::MockScimState::default(),
            reverse_rp: phase2::ReverseRpState::default(),
            protocols: phase3::ProtocolsState::default(),
            ldap_ui: phase3::LdapUiState::default(),
            assurance: phase4::AssuranceState::default(),
            agent_bridge: phase4::AgentBridgeUiState::default(),
        };
        view.refresh_breakpoints();
        view.refresh_mock_scim();
        view.refresh_reverse_rp();
        view.refresh_protocols();
        view.refresh_ldap();
        view.refresh_assurance_defaults();
        view.refresh_agent_bridge();
        if let Some(failure) = failure {
            view.message = failure;
            view.failed = true;
        }
        view.watch();
        if view.selected.is_none() {
            view.edit_environment(None);
        } else {
            if view
                .directory()
                .is_some_and(|directory| directory.environment.settings.scim_enabled)
            {
                view.refresh_scim();
            }
            if view.directory().is_some_and(|directory| {
                directory.environment.settings.supports_oidc()
                    || directory.environment.settings.supports_saml()
            }) {
                view.refresh_identity();
            }
        }
        view
    }

    /// Runs once the window can wake the app: loads the images the view draws.
    pub fn setup(&mut self, waker: rune::Waker) {
        let images = rune::ImageCache::new(waker);
        self.app_icon = Some(images.load(&include_bytes!("../assets/app-icon.png")[..]));
    }

    pub(crate) fn open_settings(&mut self) {
        self.open_menu = None;
        self.update_popover_open = false;
        self.settings_open = true;
    }

    pub(crate) fn close_settings(&mut self) {
        self.settings_open = false;
    }

    fn persist_appearance(&self) {
        let Some(path) = &self.preferences_path else {
            return;
        };
        let preferences = crate::theme::AppearancePreferences {
            color_scheme: self.color_scheme,
            surface: self.surface_style,
            theme: self.theme_preset,
            tint_with_theme: self.tint_with_theme,
        };
        if let Err(error) = preferences.save(path) {
            eprintln!("Save appearance preferences: {error}");
        }
    }

    pub(crate) fn set_surface_style(&mut self, style: crate::theme::SurfaceStyle, tx: &mut Tx) {
        self.surface_style = style;
        self.persist_appearance();
        tx.color_motion(rune::tok::motion::CALM);
    }

    pub(crate) fn set_color_scheme(&mut self, scheme: rune::ColorScheme, tx: &mut Tx) {
        self.color_scheme = scheme;
        if let Some(shell) = &self.shell {
            shell.app.set_color_scheme(scheme);
        }
        self.persist_appearance();
        tx.color_motion(rune::tok::motion::CALM);
    }

    pub(crate) fn set_theme_preset(&mut self, theme: crate::theme::ThemePreset, tx: &mut Tx) {
        self.theme_preset = theme;
        self.persist_appearance();
        tx.color_motion(rune::tok::motion::CALM);
    }

    pub(crate) fn toggle_tint_with_theme(&mut self, tx: &mut Tx) {
        self.tint_with_theme = !self.tint_with_theme;
        self.persist_appearance();
        tx.color_motion(rune::tok::motion::CALM);
    }

    /// Follows the services' change channels for as long as the workspace lives.
    fn watch(&self) {
        let lander = self.lander.clone();
        let tunnel = self.tunnel_service.clone();
        let mut tunnel_changes = tunnel.subscribe();
        self.executor.spawn(async move {
            while tunnel_changes.changed().await.is_ok() {
                let service = tunnel.clone();
                let result = tokio::task::spawn_blocking(move || service.snapshot()).await;
                lander.send(move |view, _| {
                    match result {
                        Ok(Ok(snapshot)) => {
                            view.tunnel_snapshot = snapshot;
                            if view.account_locked() {
                                view.editor = None;
                            }
                        }
                        Ok(Err(error)) => view.fail(error.to_string()),
                        Err(error) => view.fail(error.to_string()),
                    }
                    true
                });
            }
        });
        let lander = self.lander.clone();
        let store = self.store.clone();
        let mut changes = store.subscribe();
        self.executor.spawn(async move {
            while changes.changed().await.is_ok() {
                let store = store.clone();
                let result = tokio::task::spawn_blocking(move || store.snapshot()).await;
                lander.send(move |view, _| {
                    match result {
                        Ok(Ok(snapshot)) => view.replace_snapshot(snapshot),
                        Ok(Err(error)) => view.fail(error.to_string()),
                        Err(error) => view.fail(error.to_string()),
                    }
                    true
                });
            }
        });
        let lander = self.lander.clone();
        let mut identity_changes = self.identity.subscribe();
        self.executor.spawn(async move {
            while identity_changes.changed().await.is_ok() {
                lander.send(|view, _| {
                    if view.tab == Tab::ReverseRp {
                        view.refresh_reverse_rp();
                    }
                    if view.tab == Tab::Protocols {
                        view.refresh_protocols();
                    }
                    let has_idp = view.directory().is_some_and(|directory| {
                        directory.environment.settings.supports_oidc()
                            || directory.environment.settings.supports_saml()
                    });
                    if !view.tab.shows_identity() && !has_idp {
                        return matches!(view.tab, Tab::ReverseRp | Tab::Protocols);
                    }
                    if view.busy {
                        view.identity_refresh_pending = true;
                    } else {
                        view.refresh_identity();
                    }
                    true
                });
            }
        });
        let lander = self.lander.clone();
        self.executor.spawn(async move {
            let mut ticks = tokio::time::interval(std::time::Duration::from_secs(1));
            loop {
                ticks.tick().await;
                lander.send(|view, _| {
                    if !matches!(view.tab, Tab::Resilience | Tab::Lifecycle) || view.busy {
                        return false;
                    }
                    view.refresh_identity();
                    false
                });
            }
        });
        let lander = self.lander.clone();
        let mut traffic_changes = self.identity.diagnostics().subscribe();
        self.executor.spawn(async move {
            while traffic_changes.changed().await.is_ok() {
                lander.send(|view, _| {
                    if view.tab != Tab::Traffic {
                        return false;
                    }
                    view.refresh_traffic();
                    true
                });
            }
        });
        let lander = self.lander.clone();
        let mut scim_changes = self.scim_service.subscribe();
        self.executor.spawn(async move {
            while scim_changes.changed().await.is_ok() {
                lander.send(|view, _| {
                    if !matches!(view.tab, Tab::Users | Tab::Groups)
                        && view.panel != Some(WorkspacePanel::SyncTrace)
                    {
                        return false;
                    }
                    if view.busy {
                        view.scim_refresh_pending = true;
                    } else {
                        view.refresh_scim();
                    }
                    true
                });
            }
        });
        let lander = self.lander.clone();
        let mut bp_changes = self.identity.intercept().subscribe();
        self.executor.spawn(async move {
            while bp_changes.changed().await.is_ok() {
                lander.send(|view, _| {
                    view.refresh_breakpoints();
                    true
                });
            }
        });
        let lander = self.lander.clone();
        let mut mcp_changes = self.identity.agent_bridge().subscribe();
        self.executor.spawn(async move {
            while mcp_changes.changed().await.is_ok() {
                lander.send(|view, _| {
                    view.refresh_agent_bridge();
                    true
                });
            }
        });
    }

    /// Runs `work` on a blocking worker and hands its result to `land` on the UI thread.
    pub(crate) fn background<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
        land: impl FnOnce(&mut Self, T) + Send + 'static,
    ) {
        let lander = self.lander.clone();
        self.executor.spawn_blocking(move || {
            let value = work();
            lander.send(move |view, _| {
                land(view, value);
                true
            });
        });
    }

    pub(crate) fn spawn_future(&self, future: impl Future<Output = ()> + Send + 'static) {
        self.executor.spawn(future);
    }

    /// Runs `future` on the tokio runtime and hands its output to `land` on the UI thread.
    pub(crate) fn task<T: Send + 'static>(
        &self,
        future: impl Future<Output = T> + Send + 'static,
        land: impl FnOnce(&mut Self, T, &mut Tx) + Send + 'static,
    ) {
        let lander = self.lander.clone();
        self.executor.spawn(async move {
            let value = future.await;
            lander.send(move |view, tx| {
                land(view, value, tx);
                true
            });
        });
    }

    fn fail(&mut self, message: String) {
        self.message = message;
        self.failed = true;
        self.flash_dismissed_text = None;
    }

    pub(super) fn flash(&mut self, message: String) {
        self.message = message;
        self.failed = false;
        self.flash_dismissed_text = None;
    }

    pub(crate) fn open_lab_tab(&mut self) {
        if !self.account_locked() && !self.account_open {
            self.show_tab(Tab::Lab);
        }
    }

    fn directory(&self) -> Option<&Directory> {
        self.directories
            .iter()
            .find(|directory| Some(&directory.environment.id) == self.selected.as_ref())
    }

    fn replace_snapshot(&mut self, snapshot: Vec<Directory>) {
        if (self.selected.is_some() || !snapshot.is_empty())
            && !snapshot
                .iter()
                .any(|directory| Some(&directory.environment.id) == self.selected.as_ref())
        {
            self.selected = snapshot
                .first()
                .map(|directory| directory.environment.id.clone());
            self.editor = None;
        }
        self.directories = snapshot;
        let valid = self
            .directory()
            .map(|directory| match self.tab {
                Tab::Users => directory
                    .users
                    .iter()
                    .filter(|user| !user.deleted)
                    .map(|user| user.id.clone())
                    .collect::<BTreeSet<_>>(),
                Tab::Groups => directory
                    .groups
                    .iter()
                    .filter(|group| !group.deleted)
                    .map(|group| group.id.clone())
                    .collect(),
                Tab::Environments
                | Tab::Oidc
                | Tab::Saml
                | Tab::Traffic
                | Tab::Resilience
                | Tab::Lifecycle
                | Tab::Lab
                | Tab::Breakpoints
                | Tab::MockScim
                | Tab::ReverseRp
                | Tab::Protocols
                | Tab::Ldap
                | Tab::Assurance
                | Tab::AgentBridge => BTreeSet::new(),
            })
            .unwrap_or_default();
        self.selected_rows.retain(|id| valid.contains(id));
    }

    fn command(
        &mut self,
        action: impl FnOnce(Store) -> Result<(String, Option<String>), Error> + Send + 'static,
    ) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.message.clear();
        let store = self.store.clone();
        self.background(
            move || {
                let (message, selection) = action(store.clone())?;
                Ok::<_, Error>((message, selection, store.snapshot()?))
            },
            |view, result| {
                view.busy = false;
                match result {
                    Ok((message, selection, snapshot)) => {
                        if let Some(selection) = selection {
                            view.selected = Some(selection);
                            view.page = 0;
                            view.status_filter = "All";
                            if view.tab == Tab::Environments {
                                view.tab = Tab::Users;
                                view.sidebar_mode = SidebarMode::Directory;
                            }
                        }
                        view.replace_snapshot(snapshot);
                        view.close_editor();
                        view.message = message;
                        view.failed = false;
                        view.selected_rows.clear();
                    }
                    Err(error) => view.fail(error.to_string()),
                }
            },
        );
    }

    /// Opens an editor in place of whatever editor was open, unchanged so far.
    fn open_editor(&mut self, editor: Editor) {
        self.panel = None;
        self.editor = Some(editor);
        self.editor_dirty = false;
        self.discarding = false;
        self.open_menu = None;
        self.update_popover_open = false;
        self.message.clear();
    }

    pub(crate) fn active_panel(&self) -> Option<WorkspacePanel> {
        if let Some(panel) = self.panel {
            return Some(panel);
        }
        match &self.editor {
            Some(Editor::Environment { .. }) => Some(WorkspacePanel::EnvironmentSetup),
            Some(Editor::Tools { .. }) => Some(WorkspacePanel::BulkTools),
            Some(Editor::History { noun: "", .. }) => Some(WorkspacePanel::SyncTrace),
            Some(Editor::History { .. }) => Some(WorkspacePanel::ResourceHistory),
            _ => None,
        }
    }

    pub(crate) fn is_in_shell_editor(&self) -> bool {
        matches!(
            self.editor,
            Some(Editor::Environment { .. } | Editor::Tools { .. } | Editor::History { .. })
        )
    }

    pub(crate) fn open_panel(&mut self, panel: WorkspacePanel) {
        if self.busy {
            return;
        }
        self.open_menu = None;
        self.update_popover_open = false;
        match panel {
            WorkspacePanel::EnvironmentSetup => {
                self.sidebar_mode = if self.directory().is_some() {
                    SidebarMode::Directory
                } else {
                    SidebarMode::Environments
                };
                let environment = self
                    .directory()
                    .map(|directory| directory.environment.clone());
                self.edit_environment(environment.as_ref());
            }
            WorkspacePanel::BulkTools => {
                self.sidebar_mode = SidebarMode::Directory;
                self.open_tools();
            }
            WorkspacePanel::OidcPlayground => {
                self.sidebar_mode = SidebarMode::Protocols;
                self.editor = None;
                self.editor_dirty = false;
                self.discarding = false;
                self.message.clear();
                self.panel = Some(WorkspacePanel::OidcPlayground);
            }
            WorkspacePanel::ResourceHistory
            | WorkspacePanel::SyncTrace
            | WorkspacePanel::ProtocolDocument
            | WorkspacePanel::ScimImportDiff => {
                self.editor = None;
                self.editor_dirty = false;
                self.discarding = false;
                self.message.clear();
                self.panel = Some(panel);
            }
        }
    }

    pub(crate) fn close_panel(&mut self) {
        if self.busy {
            return;
        }
        if self.panel.is_some() {
            self.panel = None;
            self.message.clear();
            self.failed = false;
            return;
        }
        if self.is_in_shell_editor() {
            self.request_editor_dismiss();
        }
    }

    pub(crate) fn dismiss_flash(&mut self) {
        self.flash_dismissed_text = Some(self.message.clone());
        self.message.clear();
        self.failed = false;
        self.assurance.highlight_non_loopback = false;
    }

    pub(crate) fn visible_flash(&self) -> Option<(&str, bool)> {
        if self.message.is_empty()
            || self.flash_dismissed_text.as_deref() == Some(self.message.as_str())
        {
            return None;
        }
        Some((&self.message, self.failed))
    }

    pub(crate) fn any_fault_armed(&self) -> bool {
        self.resilience_active() || self.resilience.manual.active()
    }

    pub(crate) fn armed_fault_summary(&self) -> Option<String> {
        if let Some(run) = &self.resilience.run
            && run.active()
        {
            return Some(format!("{} ({})", run.name, run.progress()));
        }
        if self.resilience.manual.active() {
            return Some(format!("Next flow: {}", self.resilience.manual.describe()));
        }
        None
    }

    pub(crate) fn disarm_all_faults(&mut self) {
        self.identity_command(|identity, id| {
            identity.disarm_resilience(&id)?;
            identity.disarm_faults(&id)?;
            Ok("Armed faults disarmed".into())
        });
    }

    pub(crate) fn active_protocols_label(&self) -> String {
        let Some(directory) = self.directory() else {
            return String::new();
        };
        let settings = &directory.environment.settings;
        let mut parts = Vec::new();
        if settings.supports_oidc() {
            let configured = !settings.oidc_client_id.trim().is_empty()
                && (!settings.oidc_redirect_uris.is_empty() || settings.allow_any_oidc_redirect)
                && (settings.oidc_public_client || !settings.oidc_client_secret.trim().is_empty());
            parts.push(if configured {
                "OIDC"
            } else {
                "OIDC (incomplete)"
            });
        }
        if settings.supports_saml() {
            let configured = !settings.saml_acs_url.trim().is_empty();
            parts.push(if configured {
                "SAML"
            } else {
                "SAML (incomplete)"
            });
        }
        if settings.scim_enabled {
            parts.push("SCIM");
        }
        parts.join(" · ")
    }

    pub(crate) fn tunnel_footer_badge(&self) -> Option<(&'static str, &'static str)> {
        match self.tunnel_snapshot.state() {
            "connected" => Some(("Tunnel connected", "synced")),
            "authorizing" => Some(("Tunnel needs GitHub auth", "pending")),
            "failed" => Some(("Tunnel failed", "error")),
            "connecting" => Some(("Tunnel connecting", "pending")),
            _ => None,
        }
    }

    fn edit_environment(&mut self, environment: Option<&Environment>) {
        let settings = (|| {
            let base = self.tunnel_service.effective_base(&self.api_url)?;
            let certificate = environment
                .map(|environment| self.store.active_signing_key(&environment.id))
                .transpose()?
                .map(|key| key.stored.certificate_pem);
            environment::EnvironmentForm::new(environment, base, certificate)
        })();
        let settings = match settings {
            Ok(settings) => settings,
            Err(error) => {
                self.fail(error.to_string());
                return;
            }
        };
        let mut name = edit(
            environment
                .map(|environment| environment.name.as_str())
                .unwrap_or_default(),
        );
        name.focused = true;
        self.open_editor(Editor::Environment {
            settings: Box::new(settings),
            id: environment.map(|environment| environment.id.clone()),
            name,
            slug: edit(
                environment
                    .map(|environment| environment.slug.as_str())
                    .unwrap_or_default(),
            ),
        });
    }

    fn edit_user(&mut self, user: Option<&User>) {
        let fields = user.map(|user| user.fields.clone()).unwrap_or_default();
        let mut edits = [
            &fields.given_name,
            &fields.family_name,
            &fields.email,
            &fields.username,
            &fields.employee_number,
            &fields.cost_center,
            &fields.organization,
            &fields.division,
            &fields.department,
        ]
        .map(|value| edit(value));
        edits[3].focused = true;
        self.open_editor(Editor::User {
            id: user.map(|user| user.id.clone()),
            fields: Box::new(edits),
            active: user.is_none_or(|user| user.fields.active),
            manager: fields.manager_id.clone(),
            original_manager: fields.manager_id.clone(),
            attributes: edit(&scimtest_core::format_custom_attributes(&fields.attributes)),
        });
    }

    fn edit_group(&mut self, group: Option<&Group>) {
        let mut name = edit(
            group
                .map(|group| group.fields.display_name.as_str())
                .unwrap_or_default(),
        );
        name.focused = true;
        self.open_editor(Editor::Group {
            id: group.map(|group| group.id.clone()),
            name,
            search: edit(""),
            members: group
                .map(|group| group.fields.member_ids.clone())
                .unwrap_or_default(),
        });
    }

    fn select_environment(&mut self, id: String) {
        self.selected = Some(id);
        let enabled = self.directory().is_some_and(|directory| match self.tab {
            Tab::Oidc => directory.environment.settings.supports_oidc(),
            Tab::Saml => directory.environment.settings.supports_saml(),
            Tab::Resilience => {
                directory.environment.settings.supports_oidc()
                    || directory.environment.settings.supports_saml()
            }
            _ => true,
        });
        if !enabled {
            self.tab = Tab::Users;
            self.sidebar_mode = SidebarMode::Directory;
        } else if let Some(mode) = SidebarMode::for_tab(self.tab) {
            self.sidebar_mode = mode;
        }
        self.oidc = Default::default();
        self.saml = Default::default();
        self.scim_view = Default::default();
        self.resilience = Default::default();
        self.lifecycle = Default::default();
        self.refresh_mock_scim();
        self.refresh_protocols();
        self.refresh_ldap();
        self.assurance.target_url = TextEdit::new("");
        self.assurance.bearer_token = TextEdit::new("").secure();
        self.assurance.bearer_token_revealed = false;
        self.assurance.highlight_non_loopback = false;
        self.refresh_assurance_defaults();
        if matches!(self.tab, Tab::Users | Tab::Groups)
            && self
                .directory()
                .is_some_and(|directory| directory.environment.settings.scim_enabled)
        {
            self.refresh_scim();
        }
        if self.tab.shows_identity()
            || self.directory().is_some_and(|directory| {
                directory.environment.settings.supports_oidc()
                    || directory.environment.settings.supports_saml()
            })
        {
            self.refresh_identity();
        }
        self.selected_rows.clear();
        self.page = 0;
        self.status_filter = "All";
        self.panel = None;
        self.editor = None;
        self.open_menu = None;
        self.update_popover_open = false;
        self.message.clear();
    }

    fn tab_available(&self, tab: Tab) -> bool {
        match tab {
            Tab::Users | Tab::Groups | Tab::Lifecycle | Tab::MockScim | Tab::Ldap => {
                self.directory().is_some()
            }
            Tab::Oidc => self
                .directory()
                .is_some_and(|d| d.environment.settings.supports_oidc()),
            Tab::Saml => self
                .directory()
                .is_some_and(|d| d.environment.settings.supports_saml()),
            Tab::Resilience => self.directory().is_some_and(|d| {
                d.environment.settings.supports_oidc() || d.environment.settings.supports_saml()
            }),
            Tab::Protocols
            | Tab::ReverseRp
            | Tab::Traffic
            | Tab::Breakpoints
            | Tab::Lab
            | Tab::Assurance
            | Tab::Environments
            | Tab::AgentBridge => true,
        }
    }

    pub(super) fn select_sidebar_mode(&mut self, mode: SidebarMode) {
        if self.busy {
            return;
        }
        self.sidebar_mode = mode;
        let remembered = mode
            .memory_slot()
            .and_then(|slot| self.sidebar_last_tab[slot])
            .filter(|&tab| self.tab_available(tab) && SidebarMode::for_tab(tab) == Some(mode));
        let target = remembered.unwrap_or(match mode {
            SidebarMode::Directory => {
                if self.directory().is_some() {
                    Tab::Users
                } else {
                    Tab::Environments
                }
            }
            SidebarMode::Protocols => {
                if self.tab_available(Tab::Oidc) {
                    Tab::Oidc
                } else if self.tab_available(Tab::Saml) {
                    Tab::Saml
                } else {
                    Tab::Protocols
                }
            }
            SidebarMode::Debug => Tab::Traffic,
            SidebarMode::Assurance => Tab::Assurance,
            SidebarMode::Environments => Tab::Environments,
        });
        self.show_tab(target);
    }

    fn show_tab(&mut self, tab: Tab) {
        if self.busy {
            return;
        }
        self.tab = tab;
        if let Some(mode) = SidebarMode::for_tab(tab) {
            self.sidebar_mode = mode;
            if let Some(slot) = mode.memory_slot() {
                self.sidebar_last_tab[slot] = Some(tab);
            }
        }
        if tab != Tab::Assurance {
            self.assurance.bearer_token_revealed = false;
        }
        self.selected_rows.clear();
        self.page = 0;
        self.status_filter = "All";
        self.panel = None;
        self.editor = None;
        self.open_menu = None;
        self.update_popover_open = false;
        self.message.clear();
        if matches!(tab, Tab::Users | Tab::Groups)
            && self
                .directory()
                .is_some_and(|directory| directory.environment.settings.scim_enabled)
        {
            self.refresh_scim();
        }
        if tab.shows_identity() {
            self.refresh_identity();
        }
        if tab == Tab::Traffic {
            self.refresh_traffic();
        }
        if tab == Tab::Lab {
            self.refresh_lab_keys();
        }
        if tab == Tab::Breakpoints {
            self.refresh_breakpoints();
        }
        if tab == Tab::MockScim {
            self.refresh_mock_scim();
        }
        if tab == Tab::ReverseRp {
            self.refresh_reverse_rp();
        }
        if tab == Tab::Protocols {
            self.refresh_protocols();
        }
        if tab == Tab::Ldap {
            self.refresh_ldap();
        }
        if tab == Tab::Assurance {
            self.refresh_assurance_defaults();
        }
        if tab == Tab::AgentBridge {
            self.refresh_agent_bridge();
        }
    }

    pub(super) fn effective_base_url(&self) -> String {
        self.tunnel_snapshot
            .public_url
            .clone()
            .unwrap_or_else(|| self.api_url.clone())
    }

    /// Focuses the directory or traffic search, as ⌘F does.
    pub(crate) fn focus_search(&mut self) {
        if !self.busy
            && !self.account_locked()
            && !self.account_open
            && self.panel.is_none()
            && self.editor.is_none()
        {
            match self.tab {
                Tab::Users | Tab::Groups => self.search.focused = true,
                Tab::Traffic => self.traffic.filter_query.focused = true,
                _ => {}
            }
        }
    }

    /// Saves the open editor, as ⌘S does.
    pub(crate) fn save_shortcut(&mut self) {
        if !self.busy && !self.account_locked() && !self.account_open && self.editor.is_some() {
            self.save();
        }
    }

    /// Refreshes the current page, as ⌘R does.
    pub(crate) fn refresh(&mut self) {
        if self.busy
            || self.account_locked()
            || self.account_open
            || self.panel.is_some()
            || self.editor.is_some()
        {
            return;
        }
        match self.tab {
            Tab::Users | Tab::Groups => {
                if self
                    .directory()
                    .is_some_and(|directory| directory.environment.settings.scim_enabled)
                {
                    self.refresh_scim();
                } else {
                    self.command(|_| Ok(("Refreshed".into(), None)));
                }
            }
            Tab::Traffic => self.refresh_traffic(),
            Tab::Oidc | Tab::Saml | Tab::Resilience | Tab::Lifecycle => self.refresh_identity(),
            _ => self.command(|_| Ok(("Refreshed".into(), None))),
        }
    }

    fn save(&mut self) {
        if self.discarding {
            return;
        }
        let blocked = match &self.editor {
            Some(Editor::Environment { name, settings, .. }) => settings.first_error(name),
            _ => None,
        };
        if let Some((section, message)) = blocked {
            self.show_environment_error(section, message);
            return;
        }
        let environment = self.selected.clone().unwrap_or_default();
        match &self.editor {
            Some(Editor::Lifecycle(_)) => self.save_lifecycle(),
            Some(Editor::Environment {
                id,
                name,
                slug,
                settings,
            }) => {
                let settings = match settings.patch() {
                    Ok(settings) => settings,
                    Err(error) => {
                        self.fail(error.to_string());
                        return;
                    }
                };
                let id = id.clone();
                let name = name.text.clone();
                let slug = slug.text.clone();
                self.command(move |store| {
                    let environment = match id {
                        Some(id) => store.update_environment(
                            &id,
                            EnvironmentPatch {
                                name: Some(name),
                                slug: Some(slug),
                                settings,
                            },
                        )?,
                        None => store.create_environment(EnvironmentInput {
                            name,
                            slug,
                            settings,
                        })?,
                    };
                    Ok(("Environment saved".into(), Some(environment.id)))
                });
            }
            Some(Editor::User {
                id,
                fields,
                active,
                manager,
                original_manager,
                attributes,
            }) => {
                let id = id.clone();
                let [
                    given_name,
                    family_name,
                    email,
                    username,
                    employee_number,
                    cost_center,
                    organization,
                    division,
                    department,
                ] = fields.each_ref().map(|field| field.text.clone());
                let active = *active;
                let manager = manager.clone();
                let manager_changed = &manager != original_manager;
                let attributes = attributes.text.clone();
                self.command(move |store| {
                    let attributes = scimtest_core::parse_custom_attributes(&attributes)?;
                    match id {
                        Some(id) => {
                            store.update_user(
                                &environment,
                                &id,
                                UserPatch {
                                    given_name: Some(given_name),
                                    family_name: Some(family_name),
                                    email: Some(email),
                                    username: Some(username),
                                    active: Some(active),
                                    employee_number: Some(employee_number),
                                    cost_center: Some(cost_center),
                                    organization: Some(organization),
                                    division: Some(division),
                                    department: Some(department),
                                    manager_id: manager_changed.then_some(manager),
                                    attributes: Some(attributes),
                                },
                            )?;
                        }
                        None => {
                            store.create_user(
                                &environment,
                                UserInput {
                                    given_name,
                                    family_name,
                                    email,
                                    username,
                                    active,
                                    employee_number,
                                    cost_center,
                                    organization,
                                    division,
                                    department,
                                    manager_id: manager,
                                    attributes,
                                },
                            )?;
                        }
                    }
                    Ok(("User saved".into(), None))
                });
            }
            Some(Editor::Group {
                id, name, members, ..
            }) => {
                let id = id.clone();
                let display_name = name.text.clone();
                let member_ids = members.clone();
                self.command(move |store| {
                    match id {
                        Some(id) => {
                            store.update_group(
                                &environment,
                                &id,
                                GroupPatch {
                                    display_name: Some(display_name),
                                    member_ids: Some(member_ids),
                                },
                            )?;
                        }
                        None => {
                            store.create_group(
                                &environment,
                                GroupInput {
                                    display_name,
                                    member_ids,
                                },
                            )?;
                        }
                    }
                    Ok(("Group saved".into(), None))
                });
            }
            Some(Editor::Delete { target, id, .. }) => {
                let target = *target;
                let id = id.clone();
                self.command(move |store| {
                    match target {
                        DeleteTarget::Environment => store.delete_environment(&id)?,
                        DeleteTarget::User => store.delete_user(&environment, &id)?,
                        DeleteTarget::Group => store.delete_group(&environment, &id)?,
                    }
                    Ok(("Deleted".into(), None))
                });
            }
            Some(Editor::BulkDelete { target, ids }) => {
                let target = *target;
                let ids = ids.clone();
                self.command(move |store| {
                    let count = match target {
                        DeleteTarget::User => store.delete_users(&environment, &ids)?,
                        DeleteTarget::Group => store.delete_groups(&environment, &ids)?,
                        DeleteTarget::Environment => {
                            return Err(Error::Validation("Select users or groups".into()));
                        }
                    };
                    Ok((format!("Deleted {count} entries"), None))
                });
            }
            Some(Editor::RestoreBackup { backup }) => {
                let backup = *backup.clone();
                self.command(move |store| {
                    let safety = store.restore_backup(&environment, backup)?;
                    Ok((
                        format!(
                            "Backup restored; previous state saved to {}",
                            safety.display()
                        ),
                        None,
                    ))
                });
            }
            Some(Editor::Idp {
                base_url,
                trust_proxy,
                ..
            }) => {
                let base_url = base_url.text.clone();
                let trust_proxy = *trust_proxy;
                self.command(move |store| {
                    store.update_global_config(&GlobalConfigPatch {
                        idp_base_url: Some(base_url),
                        trust_forwarded_headers: Some(trust_proxy),
                        ..Default::default()
                    })?;
                    Ok(("IDP and tunnel settings saved".into(), None))
                });
            }
            Some(Editor::ConfirmTool { action }) => {
                let action = *action;
                self.command(move |store| {
                    let result = match action {
                        "clear-local" => store.clear_directory(&environment)?,
                        "activate-all" => store.set_all_active(&environment, true)?,
                        "deactivate-all" => store.set_all_active(&environment, false)?,
                        _ => store.delete_all_users(&environment)?,
                    };
                    Ok((
                        format!(
                            "Changed {} users and {} groups",
                            result.users_changed, result.groups_changed
                        ),
                        None,
                    ))
                });
            }
            Some(Editor::History { .. } | Editor::Tools { .. }) | None => {}
        }
    }
}

impl Tab {
    /// Pages that show the identity provider's state.
    fn shows_identity(self) -> bool {
        matches!(
            self,
            Self::Oidc | Self::Saml | Self::Resilience | Self::Lifecycle
        )
    }
}

/// A named state for Rune's headless `--snap --scene` runs.
type Scene = (&'static str, fn(&mut Workspace));

fn preview_update_snapshot(
    status: scimtest_core::update::Status,
) -> scimtest_core::update::Snapshot {
    use scimtest_core::update::{Snapshot, Status};
    Snapshot {
        status,
        current_version: "4.0.1".into(),
        version: "4.1.0".into(),
        notes_url: "https://github.com/rselbach/scimtest/releases/tag/v4.1.0".into(),
        highlights: vec![
            "Sidebar update indicator with release-notes preview.".into(),
            "Faster Greendale directory filtering and SCIM trace inspection.".into(),
        ],
        download_url: if matches!(status, Status::Available | Status::Failed) {
            "https://github.com/rselbach/scimtest/releases/download/v4.1.0/scimtest-4.1.0.deb"
                .into()
        } else {
            String::new()
        },
        failure: if status == Status::Failed {
            "The update download could not be verified or did not finish. scimtest will try again at the next check.".into()
        } else {
            String::new()
        },
    }
}

pub const SCENES: &[Scene] = &[
    ("users", |s| s.show_tab(Tab::Users)),
    ("groups", |s| s.show_tab(Tab::Groups)),
    ("environments", |s| {
        s.show_tab(Tab::Environments);
        if let Some(dir) = s.directories.first() {
            s.scim_view.expanded_envs.insert(dir.environment.id.clone());
        }
    }),
    ("oidc", |s| s.show_tab(Tab::Oidc)),
    ("oidc-playground", |s| {
        s.show_tab(Tab::Oidc);
        s.open_panel(WorkspacePanel::OidcPlayground);
    }),
    ("saml", |s| s.show_tab(Tab::Saml)),
    ("traffic", |s| s.show_tab(Tab::Traffic)),
    ("traffic-sample", |s| s.show_traffic_sample()),
    ("resilience", |s| {
        s.show_tab(Tab::Resilience);
        if let Some(id) = s.selected.clone()
            && let Ok(presets) = s.identity.resilience_presets(&id)
        {
            s.resilience.presets = presets;
        }
    }),
    ("resilience-armed", |s| {
        s.show_tab(Tab::Resilience);
        if let Some(id) = s.selected.clone() {
            let _ = s.identity.arm_resilience(&id, "token-outage", 2);
            if let Ok(presets) = s.identity.resilience_presets(&id) {
                s.resilience.presets = presets;
            }
            if let Ok(run) = s.identity.resilience_run(&id) {
                s.resilience.run = run;
            }
        }
    }),
    ("lifecycle", |s| s.show_tab(Tab::Lifecycle)),
    ("account", |s| s.account_open = true),
    ("account-authorizing", |s| {
        s.account_open = true;
        s.tunnel_snapshot = scimtest_core::tunnel::Snapshot {
            supported: true,
            enrollment_url: "https://github.com/login/device".into(),
            enrollment_code: "GRND-7DAL".into(),
            ..Default::default()
        };
    }),
    ("account-interrupted", |s| {
        s.account_open = true;
        s.tunnel_snapshot = scimtest_core::tunnel::Snapshot {
            supported: true,
            retry_available: true,
            error: "tunnel connection closed: Greendale recovery check".into(),
            ..Default::default()
        };
    }),
    ("account-connected", |s| {
        s.account_open = true;
        s.tunnel_snapshot = scimtest_core::tunnel::Snapshot {
            supported: true,
            connected: true,
            public_url: Some("https://scimtest.example/greendale".into()),
            github_login: "troy-barnes".into(),
            ..Default::default()
        };
    }),
    ("user-editor", |s| {
        let user = s.visible_users().into_iter().next();
        s.edit_user(user.as_ref());
    }),
    ("new-user", |s| s.edit_user(None)),
    ("group-editor", |s| {
        s.tab = Tab::Groups;
        let group = s.visible_groups().into_iter().next();
        s.edit_group(group.as_ref());
    }),
    ("environment-editor", |s| {
        let environment = s.directory().map(|directory| directory.environment.clone());
        s.edit_environment(environment.as_ref());
    }),
    ("new-environment", |s| s.edit_environment(None)),
    ("environment-oidc", |s| {
        let environment = s.directory().map(|directory| directory.environment.clone());
        s.edit_environment(environment.as_ref());
        s.disclosures.insert("oidc-claims");
        s.set_environment_step(1);
    }),
    ("environment-saml", |s| {
        let environment = s.directory().map(|directory| directory.environment.clone());
        s.edit_environment(environment.as_ref());
        s.disclosures.extend(["saml-signing", "saml-mappings"]);
        s.set_environment_step(2);
    }),
    ("environment-review", |s| {
        let environment = s.directory().map(|directory| directory.environment.clone());
        s.edit_environment(environment.as_ref());
        s.set_environment_step(4);
    }),
    ("tools", |s| s.open_tools()),
    ("idp", |s| s.open_idp()),
    ("update-ready", |s| {
        s.updates.set_preview_snapshot(preview_update_snapshot(
            scimtest_core::update::Status::Ready,
        ));
    }),
    ("update-ready-popover", |s| {
        s.updates.set_preview_snapshot(preview_update_snapshot(
            scimtest_core::update::Status::Ready,
        ));
        s.update_popover_open = true;
    }),
    ("update-available", |s| {
        s.updates.set_preview_snapshot(preview_update_snapshot(
            scimtest_core::update::Status::Available,
        ));
    }),
    ("update-failed", |s| {
        s.updates.set_preview_snapshot(preview_update_snapshot(
            scimtest_core::update::Status::Failed,
        ));
    }),
    ("account-update-ready", |s| {
        s.account_open = true;
        s.updates.set_preview_snapshot(preview_update_snapshot(
            scimtest_core::update::Status::Ready,
        ));
    }),
    ("lab", |s| {
        s.show_tab(Tab::Lab);
        if let Ok(xsw) = scimtest_core::lab::sample_xsw_saml(&s.store, s.selected.as_deref()) {
            let trust = scimtest_core::lab::TrustContext::from_store(&s.store, None);
            let report = scimtest_core::lab::inspect(&xsw, &trust);
            s.lab.input = TextEdit::new(&xsw);
            s.lab.primary_edit = TextEdit::new(&report.pretty_primary);
            s.lab.report = Some(report);
        }
    }),
    ("lab-diff", |s| {
        s.lab.subtab = lab::LabSubtab::Diff;
        s.lab.diff_left = TextEdit::new(
            r#"{"sub":"user_troy","email":"troy@greendale.edu","role":"student","iat":100}"#,
        );
        s.lab.diff_right = TextEdit::new(
            r#"{"sub":"user_troy","email":"troy@greendale.edu","role":"repairman","iat":200}"#,
        );
        s.show_tab(Tab::Lab);
        s.run_lab_diff();
    }),
    ("lab-pki", |s| {
        s.lab.subtab = lab::LabSubtab::Pki;
        s.show_tab(Tab::Lab);
    }),
    ("command-palette", |s| {
        s.open_palette();
    }),
    ("breakpoints", |s| {
        s.identity.intercept().set_enabled(true);
        s.show_tab(Tab::Breakpoints);
    }),
    ("mock-scim", |s| {
        if let Some(id) = s.selected.clone() {
            let mut cfg = scimtest_core::scim::server::ScimServerConfig::default_for(&id);
            cfg.enabled = true;
            cfg.preset = scimtest_core::scim::server::ScimServerPreset::Entra;
            cfg.bearer_token = "scim_greendale_demo_token".into();
            cfg.require_etag = true;
            let _ = s.store.save_scim_server_config(&cfg);
        }
        s.show_tab(Tab::MockScim);
    }),
    ("reverse-rp", |s| {
        let mut idp = scimtest_core::rp::ExternalIdp::new_draft("Okta Greendale Staging");
        idp.slug = "okta-greendale".into();
        idp.protocol = "both".into();
        idp.oidc_issuer = "https://greendale.okta.com/oauth2/default".into();
        idp.oidc_authorization_endpoint =
            "https://greendale.okta.com/oauth2/default/v1/authorize".into();
        idp.oidc_token_endpoint = "https://greendale.okta.com/oauth2/default/v1/token".into();
        idp.oidc_client_id = "0oa_greendale_rp".into();
        idp.saml_sso_url = "https://greendale.okta.com/app/greendale/sso/saml".into();
        let _ = s.store.save_external_idp(&idp);
        s.show_tab(Tab::ReverseRp);
    }),
    ("protocols-mcp", |s| {
        s.protocols.subtab = phase3::ProtocolsSubtab::Mcp;
        s.show_tab(Tab::Protocols);
    }),
    ("protocols-ssf", |s| {
        s.protocols.subtab = phase3::ProtocolsSubtab::Ssf;
        if let Some(id) = s.selected.clone() {
            let _ = s.identity.ssf().emit(
                &s.store,
                &id,
                "http://127.0.0.1:8080/oidc/greendale",
                scimtest_core::ssf::SsfEventType::SessionRevoked,
                "troy@greendale.edu",
                "Lifecycle Leaver run",
            );
        }
        s.show_tab(Tab::Protocols);
    }),
    ("ldap", |s| {
        s.show_tab(Tab::Ldap);
    }),
    ("gauntlet", |s| {
        s.assurance.subtab = phase4::AssuranceSubtab::Gauntlet;
        if let Some(id) = s.selected.clone() {
            let store = s.store.clone();
            let base = s.api_url.clone();
            if let Ok(card) =
                s.executor
                    .block_on(scimtest_core::assurance::run_42_probe_security_gauntlet(
                        &store, &id, &base, false,
                    ))
            {
                s.assurance.gauntlet_card = Some(card);
            }
        }
        s.show_tab(Tab::Assurance);
    }),
    ("agent-bridge", |s| {
        s.identity.agent_bridge().set_read_only_lock(true);
        s.identity.agent_bridge().record(
            "list_environments",
            false,
            true,
            "Listed 1 environments".into(),
        );
        s.identity.agent_bridge().record(
            "create_user",
            true,
            false,
            "Blocked by Desktop Read-Only Lock".into(),
        );
        s.show_tab(Tab::AgentBridge);
    }),
];
