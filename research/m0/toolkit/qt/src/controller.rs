//! `Spike`: the QML singleton through which the interface reports input and reads state.
//! Everything it does is delegated to `app.rs`.

#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;
    }

    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[qml_singleton]
        #[qproperty(QString, test)]
        /// 0 follows the desktop's light/dark preference, 1 light, 2 dark (`--scheme`).
        #[qproperty(i32, scheme)]
        #[qproperty(bool, grabbed)]
        #[qproperty(bool, grab_active, cxx_name = "grabActive")]
        #[qproperty(QString, grab_text, cxx_name = "grabText")]
        type Spike = super::SpikeRust;

        /// Scripted steps for the QML side of a test (expandAll, scroll, flicks, collapseAll).
        #[qsignal]
        fn command(self: Pin<&mut Spike>, name: QString);

        #[qinvokable]
        fn tick(self: Pin<&mut Spike>);

        #[qinvokable]
        fn phase(self: &Spike, name: &QString);

        #[qinvokable]
        #[cxx_name = "surfaceClicked"]
        fn surface_clicked(self: Pin<&mut Spike>);

        #[qinvokable]
        #[cxx_name = "surfaceFocusChanged"]
        fn surface_focus_changed(self: Pin<&mut Spike>, focused: bool);

        #[qinvokable]
        #[cxx_name = "windowActiveChanged"]
        fn window_active_changed(self: Pin<&mut Spike>, active: bool);

        #[qinvokable]
        #[cxx_name = "textEdited"]
        fn text_edited(self: &Spike, text: &QString);

        #[qinvokable]
        #[cxx_name = "tabChanged"]
        fn tab_changed(self: &Spike, index: i32);
    }

    impl cxx_qt::Initialize for Spike {}
}

use std::pin::Pin;

use cxx_qt_lib::QString;

use crate::app::with_app;
use crate::log::emit;
use crate::metrics::metrics;

#[derive(Default)]
pub struct SpikeRust {
    test: QString,
    scheme: i32,
    grabbed: bool,
    grab_active: bool,
    grab_text: QString,
}

impl cxx_qt::Initialize for qobject::Spike {
    fn initialize(mut self: Pin<&mut Self>) {
        let test = with_app(|a| a.cfg.test.name()).unwrap_or("interactive");
        self.as_mut().set_test(QString::from(test));
        let scheme = with_app(|a| a.cfg.scheme).unwrap_or(0);
        self.as_mut().set_scheme(i32::from(scheme));
        self.refresh();
    }
}

impl qobject::Spike {
    fn refresh(mut self: Pin<&mut Self>) {
        if let Some((grabbed, active, text)) = with_app(|a| a.grab_state()) {
            self.as_mut().set_grabbed(grabbed);
            self.as_mut().set_grab_active(active);
            let text = QString::from(text.as_str());
            if *self.grab_text() != text {
                self.as_mut().set_grab_text(text);
            }
        }
    }

    pub fn tick(mut self: Pin<&mut Self>) {
        let commands = with_app(|a| {
            a.tick();
            a.take_commands()
        })
        .unwrap_or_default();
        for c in commands {
            emit("command", serde_json::json!({"name": c}));
            self.as_mut().command(QString::from(c));
        }
        self.refresh();
    }

    pub fn phase(&self, name: &QString) {
        metrics().phase(&name.to_string());
        emit("phase", serde_json::json!({"name": name.to_string()}));
    }

    pub fn surface_clicked(self: Pin<&mut Self>) {
        with_app(|a| a.surface_clicked());
        self.refresh();
    }

    pub fn surface_focus_changed(self: Pin<&mut Self>, focused: bool) {
        with_app(|a| a.surface_focus_changed(focused));
        self.refresh();
    }

    pub fn window_active_changed(self: Pin<&mut Self>, active: bool) {
        with_app(|a| a.window_active_changed(active));
        self.refresh();
    }

    pub fn text_edited(&self, text: &QString) {
        // Same rule as keys (app.rs, logs_input): only where a person types on purpose.
        let logs = with_app(|a| matches!(a.cfg.test, crate::app::Test::Interactive));
        if logs == Some(true) {
            emit("text-edited", serde_json::json!({"text": text.to_string()}));
        }
    }

    pub fn tab_changed(&self, index: i32) {
        emit("tab-changed", serde_json::json!({"index": index}));
    }
}
