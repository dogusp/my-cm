//! my-cm, the executable: the window (Qt Quick through cxx-qt) and its bridge to the core.
//!
//! The interface only draws and reports input. What it shows is decided in [`view`]; the
//! QObjects in [`bridge`] copy that into properties and turn input into calls on it;
//! [`desktop`] connects the running program to the desktop (single instance, light or dark).

pub mod bridge;
pub mod cli;
pub mod desktop;
pub mod library;
pub mod process;
pub mod view;

use std::process::ExitCode;
use std::time::Duration;

use cxx_qt_lib::{QGuiApplication, QQmlApplicationEngine};

use crate::bridge::qtglue;
use my_cm_platform::instance::ActivationRequest;

pub use my_cm_platform::APP_ID;

/// The name people and screen readers see, and the window's title.
pub const DISPLAY_NAME: &str = "my-cm";

/// How long, at exit, giving the single-instance name up and the core's tasks may take.
const SHUTDOWN_GRACE: Duration = Duration::from_millis(500);

/// How long, at exit, the sources' tasks may take to finish deleted items and to bring back
/// those whose Undo was asked for (`library::Library::shutdown`). Longer than the rest: a
/// source on a network share answers at its server's pace, and an Undo must not be lost to a
/// short timer. A local folder takes milliseconds.
const LIBRARY_GRACE: Duration = Duration::from_secs(5);

/// Runs the program with the process's command line; returns its exit status.
pub fn run() -> ExitCode {
    // Before anything else, with one thread: nothing may attach to the process or dump it
    // from here on (ARCHITECTURE section 2.1).
    if let Err(error) = process::harden() {
        let _ = print(&mut std::io::stderr(), &format!("my-cm: {error}\n"));
        return ExitCode::FAILURE;
    }

    let options = match cli::parse(std::env::args_os().skip(1)) {
        Ok(cli::Command::Run(options)) => options,
        Ok(cli::Command::Help) => return print(&mut std::io::stdout(), cli::USAGE),
        Ok(cli::Command::Version) => {
            let version = format!("{DISPLAY_NAME} {}\n", env!("CARGO_PKG_VERSION"));
            return print(&mut std::io::stdout(), &version);
        }
        Err(error) => {
            let _ = print(
                &mut std::io::stderr(),
                &format!("my-cm: {error}\n\n{}", cli::USAGE),
            );
            return ExitCode::from(2);
        }
    };

    // Still with one thread: it changes the environment Qt reads when the application object
    // is created, and takes the launcher's tokens out of it, so they are read here first.
    // Nothing writes the environment after this.
    let request = ActivationRequest::activate_from_environment();
    qtglue::ffi::prepare_platform();

    // The only subscriber of the process; if one were set already, that one keeps logging.
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();

    match process::raise_open_files_limit() {
        Ok(limit) => tracing::debug!(?limit, "open files limit"),
        Err(error) => tracing::warn!("my-cm could not raise its open files limit: {error}"),
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("my-cm-core")
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::error!("my-cm cannot start its core: {error}");
            return ExitCode::FAILURE;
        }
    };

    // From here on SIGTERM and SIGINT close my-cm the way its Close button does.
    let termination = match desktop::Termination::install(runtime.handle()) {
        Ok(termination) => Some(termination),
        Err(error) => {
            tracing::warn!("my-cm cannot close cleanly on SIGTERM or SIGINT: {error}");
            None
        }
    };

    // Before any window: a later start hands its request to the running my-cm and ends here.
    // A signal while this runs ends the start where it is.
    let start_options = desktop::StartOptions::default();
    let started = runtime.block_on(async {
        match &termination {
            Some(termination) => {
                desktop::start_unless(&request, &start_options, termination.wait()).await
            }
            None => desktop::start(&request, &start_options).await.map(Some),
        }
    });
    let desktop = match started {
        Ok(None | Some(desktop::Start::Forwarded)) => return ExitCode::SUCCESS,
        Ok(Some(desktop::Start::Run(desktop))) => desktop,
        Err(error) => {
            tracing::error!("{error}");
            return ExitCode::FAILURE;
        }
    };
    bridge::shell::set_startup_look(bridge::shell::StartupLook {
        desktop: desktop.theme,
        forced: options.color_scheme,
    });

    let (code, following) = if termination
        .as_ref()
        .is_some_and(desktop::Termination::requested)
    {
        // Asked to quit before there was a window: there is nothing to show.
        (
            ExitCode::SUCCESS,
            Some(desktop.follow(runtime.handle(), |_| false, |_| false)),
        )
    } else {
        run_window(desktop, &request, &runtime, termination.as_ref())
    };
    if let Some(following) = following
        && runtime
            .block_on(async { tokio::time::timeout(SHUTDOWN_GRACE, following.stop()).await })
            .is_err()
    {
        tracing::warn!("my-cm did not give its bus name up in time; it goes with the connection");
    }
    runtime.shutdown_timeout(SHUTDOWN_GRACE);
    code
}

/// Opens the window and runs Qt's event loop until it closes.
fn run_window(
    desktop: desktop::Desktop,
    request: &ActivationRequest,
    runtime: &tokio::runtime::Runtime,
    termination: Option<&desktop::Termination>,
) -> (ExitCode, Option<desktop::Following>) {
    let mut app = QGuiApplication::new();
    qtglue::ffi::set_identity(APP_ID, DISPLAY_NAME);
    if !qtglue::ffi::qt_private_api_matches() {
        // The dynamic linker refuses another minor version's private symbols, so this is a
        // second line only: the activation code checks it again and then leaves the token out.
        tracing::warn!(
            "this Qt is not the version my-cm was built for; windows come up without the \
             launcher's activation token"
        );
    }

    let failed = qtglue::ffi::load_fonts();
    if !failed.is_empty() {
        // The bundled fonts are compiled in; if they do not load, the build is broken, and
        // drawing with whatever the system has would hide that.
        tracing::error!("the bundled fonts did not load: {failed}");
        return (ExitCode::FAILURE, None);
    }

    let mut engine = QQmlApplicationEngine::new();
    let loaded = engine.as_mut().is_some_and(qtglue::ffi::load_main_window);
    let Some(shell) = bridge::shell::shell_thread().filter(|_| loaded) else {
        tracing::error!("the window did not load (Qt's messages above say why)");
        return (ExitCode::FAILURE, None);
    };

    // The sources are read from now on; the tree shows their sections while they are.
    let library = start_library(runtime.handle());

    // The first size comes from the screen the window will open on; then it is shown, with
    // the launcher's startup ID set first on X11.
    let (width, height) = view::shell::initial_window_size(
        qtglue::ffi::main_window_available_width(),
        qtglue::ffi::main_window_available_height(),
    );
    qtglue::ffi::show_main_window(
        to_i32(width),
        to_i32(height),
        request
            .platform_data
            .startup_id
            .as_deref()
            .unwrap_or_default(),
    );
    tracing::info!(width, height, "the window is open");
    // This start's own request, with the launcher's token: the window comes to the front and
    // the launcher stops showing "starting". Queued, so it runs on the event loop once the
    // window's surface exists.
    let own = request.clone();
    if shell
        .queue(move |shell| shell.handle_request(&own))
        .is_err()
    {
        tracing::warn!("the window went away before it was shown");
    }

    let following = desktop.follow(
        runtime.handle(),
        {
            let shell = shell.clone();
            move |theme| {
                shell
                    .queue(move |shell| shell.set_desktop_theme(theme))
                    .is_ok()
            }
        },
        {
            let shell = shell.clone();
            move |request| {
                shell
                    .queue(move |shell| shell.handle_request(&request))
                    .is_ok()
            }
        },
    );
    // Closing the window (its button, the window manager, a signal) gives the name up at once.
    let quitter = following.quitter();
    bridge::shell::set_quit_hook(Box::new(move || quitter.quit()));
    if let Some(termination) = termination {
        termination.on_close(move || shell.queue(|_| qtglue::ffi::close_main_window()).is_ok());
    }

    let code = app.as_mut().map_or(1, QGuiApplication::exec);
    // The window goes before the application object it belongs to.
    drop(engine);
    drop(app);
    // Deleted items whose Undo was still offered are removed for good; those whose Undo was
    // asked for are brought back, or kept to be brought back at the next start.
    if let Some(library) = library
        && !runtime.block_on(library.shutdown(LIBRARY_GRACE))
    {
        tracing::warn!("a source did not finish in time; its deleted items are swept later");
    }
    (
        ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Some(following),
    )
}

/// Starts reading the sources (for now the default one) and hands the tree its requests
/// channel. `None` when there is no tree, or no folder for the default source (the tree then
/// says so).
fn start_library(runtime: &tokio::runtime::Handle) -> Option<library::Library> {
    let Some(tree) = bridge::tree::tree_thread() else {
        tracing::error!("the window has no connection tree");
        return None;
    };
    let Some(root) = my_cm_sources::default_location() else {
        let _ = tree.queue(|tree| tree.set_no_source(library::NO_DATA_FOLDER.to_owned()));
        return None;
    };
    let sources = vec![library::SourceConfig {
        name: library::DEFAULT_SOURCE_NAME.to_owned(),
        root: root.clone(),
        default: true,
    }];
    let shown = sources
        .iter()
        .map(|source| {
            view::snapshot::SourceSnapshot::empty(
                source.name.clone(),
                view::snapshot::Availability::Reading,
            )
        })
        .collect();
    // The sections first, so the tasks' first snapshots, queued after this, find them.
    if tree.queue(move |tree| tree.set_sources(shown)).is_err() {
        return None;
    }
    let sink: library::Sink = {
        let tree = tree.clone();
        std::sync::Arc::new(move |event| tree.queue(move |tree| tree.handle_event(event)).is_ok())
    };
    // Undos that could not be done at the last closing, kept in my-cm's private data folder
    // (`<data>/my-cm`, the default source's parent).
    let kept = root
        .parent()
        .map(|app_dir| library::Kept::new(app_dir.join(library::KEPT_FILE_NAME)));
    let library = library::Library::start(runtime, sources, kept, sink);
    let client = library.client();
    // Nothing the tree sends before this needs the tasks: they are reading.
    let _ = tree.queue(move |tree| tree.attach(client));
    Some(library)
}

/// Window sizes are small; one past `i32::MAX` cannot happen, and would show as the maximum.
fn to_i32(value: u32) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

/// Writes `text` to a standard stream. A closed stream is not an error worth more than the
/// exit status.
fn print(stream: &mut impl std::io::Write, text: &str) -> ExitCode {
    match stream
        .write_all(text.as_bytes())
        .and_then(|()| stream.flush())
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
