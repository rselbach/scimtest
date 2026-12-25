mod icons;
mod information;
mod menus;
mod theme;
mod updates;
mod workspace;

use std::{
    path::PathBuf,
    sync::{Mutex, OnceLock},
};

use anyhow::{Context, Result};
use rune::{App, AppHandle, AppSpec, WindowHandle, WindowOptions, WindowSpec};
use scimtest_core::{
    Store,
    model::EnvironmentInput,
    runtime::{Launch, Options, Runtime},
    update::{Status, Updater},
};
use workspace::{Lander, Services, Workspace};

/// The app's windows, for code that opens or updates them.
pub struct Shell {
    pub app: AppHandle<Workspace>,
    pub information: AppHandle<information::Information>,
    pub information_window: WindowHandle,
}

/// What the process stops when it ends: `on_close` and `on_quit` both run `finish()`, which
/// is idempotent via `LIFETIME`, and `orderly_exit` ensures `try_run` returns cleanly.
struct Lifetime {
    service: Option<Runtime>,
    updater: Option<Updater>,
    update_task: Option<tokio::task::JoinHandle<()>>,
    update_cancel: tokio_util::sync::CancellationToken,
    executor: tokio::runtime::Handle,
}

static LIFETIME: OnceLock<Mutex<Option<Lifetime>>> = OnceLock::new();

fn finish() {
    let Some(lifetime) = LIFETIME.get() else {
        return;
    };
    let Some(lifetime) = lifetime
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
    else {
        return;
    };
    lifetime.update_cancel.cancel();
    if let Some(updater) = &lifetime.updater {
        updater.cancel();
    }
    if let Some(task) = lifetime.update_task
        && let Err(error) = lifetime.executor.block_on(task)
    {
        eprintln!("Join update worker: {error}");
    }
    if let Some(service) = lifetime.service
        && let Err(error) = lifetime.executor.block_on(service.shutdown())
    {
        eprintln!("Shutdown scimtest: {error:#}");
    }
    if let Some(updater) = lifetime.updater
        && updater.snapshot().status == Status::Ready
        && let Err(error) = lifetime.executor.block_on(updater.apply(false))
    {
        eprintln!("Install update on quit: {error:#}");
    }
}

fn spec() -> AppSpec<Workspace> {
    AppSpec {
        min_size: Some((960.0, 640.0)),
        setup: Some(|s, waker| s.setup(waker)),
        on_key: Some(menus::on_key),
        scenes: workspace::SCENES,
        ..AppSpec::new(
            "scimtest",
            (1280.0, 788.0),
            || unreachable!("the app supplies its first state"),
            workspace::view,
        )
    }
}

/// Builds the app around `services`, with its windows and menus.
fn app(
    services: impl FnOnce(Lander, Shell) -> Services + 'static,
    initial_color_scheme: rune::ColorScheme,
    argv: Option<Vec<String>>,
) -> (App<Workspace>, AppHandle<Workspace>) {
    let buttons = (workspace::view::TOOLBAR_HEIGHT - rune::Chrome::TRAFFIC_LIGHT) / 2.0;
    let mut app = App::new(spec())
        .chrome(rune::Chrome {
            full_size_content: true,
            traffic_lights: Some((buttons + 4.0, buttons)),
            drag_regions: true,
        })
        .color_scheme(initial_color_scheme)
        .standard_menus()
        .on_close(|_, _| finish())
        .on_quit(|_, _| finish());
    if cfg!(target_os = "macos") {
        app = app.window_options(WindowOptions {
            transparent: true,
            ..Default::default()
        });
    }
    if let Some(argv) = argv {
        app = app.args(argv);
    }
    let handle = app.handle();
    if initial_color_scheme != rune::ColorScheme::System {
        handle.set_color_scheme(initial_color_scheme);
    }
    let (information, information_window) = app.window(
        WindowSpec::new(
            "information",
            AppSpec {
                min_size: Some((400.0, 280.0)),
                on_key: Some(information::on_key),
                ..AppSpec::new(
                    "scimtest",
                    (620.0, 480.0),
                    information::Information::default,
                    information::view,
                )
            },
        )
        .chrome(rune::Chrome {
            full_size_content: false,
            ..rune::Chrome::DEFAULT
        })
        .options(WindowOptions {
            visible: false,
            ..Default::default()
        }),
    );
    let shell = Shell {
        app: handle.clone(),
        information,
        information_window,
    };
    let landing = handle.clone();
    let lander = Lander::new(move |update| landing.update_if(update));
    let app = app.init(move || {
        let workspace = Workspace::new(services(lander, shell));
        workspace.watch_updates();
        workspace
    });
    (app, handle)
}

fn main() -> Result<()> {
    rune::orderly_exit();
    rune::prewarm_gpu();
    rune::set_app_id(scimtest_core::update::BUNDLE_ID);
    #[cfg(target_os = "linux")]
    if let Err(error) =
        rune::set_app_icon(include_bytes!("../../../packaging/linux/icons/256x256.png").as_slice())
    {
        eprintln!("Set application icon: {error}");
    }
    let workers = std::thread::available_parallelism()
        .map(|count| count.get().clamp(2, 4))
        .unwrap_or(2);
    let executor = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()?;
    if let Some(state) = std::env::var_os("SCIMTEST_PREVIEW_STATE") {
        return preview(executor, PathBuf::from(state));
    }
    let options = Options::parse_cli();
    let no_open = options.no_open;
    let termination_listener = {
        let _entered = executor.enter();
        scimtest_core::runtime::listen_for_termination()?
    };
    let service = match executor.block_on(Runtime::launch_desktop(options, executor.handle()))? {
        Launch::Started(service) => *service,
        Launch::Existing(instance) => {
            if !no_open {
                executor.block_on(instance.open())?;
            }
            return Ok(());
        }
    };
    let mut activations = service.subscribe_activation();
    let store = service.store.clone();
    let identity = service.identity.clone();
    let scim = service.scim.clone();
    let tunnel = service.tunnel.clone();
    let url = service.url.clone();
    let state_file = service.state_file.clone();
    let updater = match updates::new(&state_file) {
        Ok(updater) => Some(updater),
        Err(error) => {
            eprintln!("Updates unavailable: {error}");
            None
        }
    };
    let update_cancel = tokio_util::sync::CancellationToken::new();
    let update_task = updater.clone().map(|updater| {
        let cancel = update_cancel.clone();
        executor.spawn(async move { updater.run(cancel).await })
    });
    eprintln!("scimtest API: {url}");
    eprintln!("State: {}", state_file.display());
    if LIFETIME
        .set(Mutex::new(Some(Lifetime {
            service: Some(service),
            updater: updater.clone(),
            update_task,
            update_cancel,
            executor: executor.handle().clone(),
        })))
        .is_err()
    {
        anyhow::bail!("scimtest started twice");
    }
    let handle = executor.handle().clone();
    let update_label = updater
        .is_some()
        .then(|| updates::Controller::new(updater.clone(), store.clone()).menu_label());
    let preferences_path = theme::AppearancePreferences::path_for(&state_file);
    let initial_prefs = theme::AppearancePreferences::load(&preferences_path);
    let (mut app, shell) = app(
        move |lander, shell| Services {
            updates: updates::Controller::new(updater, store.clone()),
            store,
            identity,
            scim,
            tunnel,
            executor: handle,
            api_url: url,
            lander,
            shell: Some(shell),
            preferences_path: Some(preferences_path),
        },
        initial_prefs.color_scheme,
        Some(Vec::new()),
    );
    for item in menus::items(update_label) {
        app = app.menu_item(item);
    }
    let termination = shell.clone();
    executor.spawn(async move {
        match termination_listener.wait().await {
            Ok(()) => termination.quit(),
            Err(error) => eprintln!("Listen for termination: {error}"),
        }
    });
    let _tray = start_tray(shell.clone());
    let activation = shell.clone();
    executor.spawn(async move {
        while activations.changed().await.is_ok() {
            activation.open();
        }
    });
    if let Some(marker) = information::release_notes_due(&state_file) {
        let notes = shell.clone();
        executor.spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(750)).await;
            notes.update(move |s, _| {
                let (title, body) = information::release_notes();
                information::show_message(s.shell.as_ref(), title, body);
                if let Err(error) =
                    information::remember_version(marker, scimtest_core::runtime::version())
                {
                    eprintln!("Remember release notes version: {error}");
                }
            });
        });
    }
    let run = app
        .try_run()
        .map_err(anyhow::Error::msg)
        .context("Run scimtest");
    drop(_tray);
    finish();
    run
}

fn start_tray(shell: AppHandle<Workspace>) -> Option<rune::Tray> {
    let mut pixels = vec![0u8; 16 * 16 * 4];
    for y in 3..13 {
        for x in 3..13 {
            let border = x == 3 || x == 12 || y == 3 || y == 12;
            let inner = (x == 6 || x == 9) && (6..10).contains(&y);
            if border || inner {
                let idx = (y * 16 + x) * 4;
                pixels[idx] = 0;
                pixels[idx + 1] = 0;
                pixels[idx + 2] = 0;
                pixels[idx + 3] = 255;
            }
        }
    }
    let icon = rune::TrayIcon::rgba(16, 16, pixels).template(true);
    let spec = rune::TraySpec::new("scimtest-desktop", "scimtest", icon)
        .tooltip("scimtest — Local Identity Workbench")
        .menu(vec![
            rune::TrayItem::action("open", "Open scimtest"),
            rune::TrayItem::action("palette", "Command Palette (⌘K)"),
            rune::TrayItem::action("lab", "Inspector & Lab"),
            rune::TrayItem::Separator,
            rune::TrayItem::action("disarm", "Disarm All Faults"),
            rune::TrayItem::Separator,
            rune::TrayItem::action("quit", "Quit scimtest"),
        ]);
    match rune::Tray::new(spec, move |event| match event {
        rune::TrayEvent::Activate { .. } => shell.open(),
        rune::TrayEvent::Menu(id) => match id.as_str() {
            "open" => shell.open(),
            "palette" => {
                shell.open();
                shell.update(|s, _| s.open_palette());
            }
            "lab" => {
                shell.open();
                shell.update(|s, _| s.open_lab_tab());
            }
            "disarm" => shell.update(|s, _| s.disarm_all_faults()),
            "quit" => shell.quit(),
            _ => {}
        },
        _ => {}
    }) {
        Ok(tray) => Some(tray),
        Err(rune::TrayError::Unsupported) => None,
        Err(error) => {
            eprintln!("Tray unavailable: {error}");
            None
        }
    }
}

/// Runs the workspace on the state file at `state`, without the server, so Rune's headless
/// flags (`--snap`, `--tree`, `--script`) can drive it. An empty file gets the Greendale sample.
fn preview(executor: tokio::runtime::Runtime, state: PathBuf) -> Result<()> {
    let store = Store::open(&state).with_context(|| format!("Open {}", state.display()))?;
    if store.snapshot()?.is_empty() {
        let environment = store.create_environment(EnvironmentInput {
            name: "Greendale Portal".into(),
            slug: "greendale-portal".into(),
            settings: scimtest_core::configuration::SettingsPatch {
                oidc_enabled: Some(true),
                oidc_client_id: Some("greendale-portal".into()),
                oidc_redirect_uris: Some(vec!["http://127.0.0.1:3000/callback".into()]),
                allow_any_oidc_redirect: Some(true),
                oidc_jwt_access_tokens: Some(true),
                saml_enabled: Some(true),
                saml_entity_id: Some("https://greendale.edu/sp".into()),
                saml_acs_url: Some("http://127.0.0.1:3000/saml/acs".into()),
                saml_slo_url: Some("http://127.0.0.1:3000/saml/slo".into()),
                scim_enabled: Some(true),
                scim_base_url: Some("http://127.0.0.1:3000/scim/v2".into()),
                scim_bearer_token: Some("greendale-scim-token".into()),
                include_groups_claim: Some(true),
                ..Default::default()
            },
        })?;
        store.active_signing_key(&environment.id)?;
        store.seed_sample(&environment.id)?;
    }
    let identity = scimtest_core::oidc::Identity::new(store.clone());
    let scim = scimtest_core::scim::Service::new(store.clone());
    let tunnel = {
        let _entered = executor.enter();
        scimtest_core::tunnel::Service::new(store.clone(), None, 1)?
    };
    let handle = executor.handle().clone();
    let preferences_path = theme::AppearancePreferences::path_for(&state);
    let initial_prefs = theme::AppearancePreferences::load(&preferences_path);
    let (mut app, _) = app(
        move |lander, shell| Services {
            updates: updates::Controller::new(None, store.clone()),
            store,
            identity,
            scim,
            tunnel,
            executor: handle,
            api_url: "http://127.0.0.1:8080".into(),
            lander,
            shell: Some(shell),
            preferences_path: Some(preferences_path),
        },
        initial_prefs.color_scheme,
        None,
    );
    for item in menus::items(None) {
        app = app.menu_item(item);
    }
    app.try_run().map_err(anyhow::Error::msg)
}
