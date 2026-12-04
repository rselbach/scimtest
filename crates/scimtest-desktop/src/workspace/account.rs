use rune::{Color, El, LiveRegion, Tx, col, el, icon, row, text};
use rune_kit::{Button, ButtonVariant, Loader};

use super::{
    Workspace,
    view::{font_text, rule},
};
use crate::{
    icons,
    theme::{BOLD, SEMIBOLD, Ui},
};

/// A wrapping status line: announced politely, or assertively when it reports a failure.
fn account_status(key: &str, message: String, failed: bool, ui: &Ui) -> El {
    text(message)
        .key(key.to_owned())
        .role(if failed { "alert" } else { "status" })
        .live_region(if failed {
            LiveRegion::Assertive
        } else {
            LiveRegion::Polite
        })
        .font(ui.font(13.0, 400.0))
        .color(if failed { ui.p.danger } else { ui.p.muted })
        .w_full()
        .wrap()
}

fn hex(value: u32) -> Color {
    rune::color::hex(&format!("#{value:06x}")).unwrap_or(Color::BLACK)
}

impl Workspace {
    pub(super) fn account_locked(&self) -> bool {
        self.tunnel_service.required() && !self.tunnel_snapshot.connected
    }

    /// Leaves the account screen for the workspace, unless signing in is still required.
    fn close_account(&mut self) {
        if self.account_locked() || self.account_busy {
            return;
        }
        self.account_open = false;
        self.message.clear();
        self.failed = false;
    }

    pub(super) fn account_screen(&self, ui: &Ui, inset: f32, layer: &mut Vec<El>) -> El {
        let p = ui.p;
        let k = &ui.k;
        let snapshot = &self.tunnel_snapshot;
        let locked = self.account_locked();
        let state = snapshot.state();
        let (title, description) = match state {
            "connected" => (
                "Connected to scimtest",
                "Your public URL is ready for OIDC and SAML integrations.",
            ),
            "authorizing" | "connecting" => (
                "Sign in to use scimtest",
                "Link a GitHub account to this installation before creating environments or running identity tests.",
            ),
            "unavailable" if locked => (
                "Sign in to use scimtest",
                "Link a GitHub account to this installation before creating environments or running identity tests.",
            ),
            "failed" => (
                "Connection interrupted",
                "Retry the connection to continue using your public URL.",
            ),
            _ => (
                "Local connection",
                "This preview works locally. Public URLs require a build with an application profile.",
            ),
        };

        let mut logo = el()
            .key("account-topbar-icon")
            .size(24.0, 24.0)
            .radius(6.0)
            .a11y_hidden();
        if let Some(image) = &self.app_icon {
            logo = logo.pixels(image.pixels());
        }
        let mut topbar = row()
            .key("desktop-auth-topbar")
            .w_full()
            .h(super::view::TOOLBAR_HEIGHT)
            .pl(if inset > 0.0 { inset + 12.0 } else { 18.0 })
            .pr(18.0)
            .gap(9.0)
            .window_drag()
            .center_y()
            .fill(p.toolbar)
            .child(logo)
            .child(font_text("scimtest", 13.5, SEMIBOLD, p.topbar_fg, ui))
            .child(el().grow(1.0));
        if self.updates.show_pill() {
            topbar = topbar.child(self.updates.topbar_control(
                self.update_popover_open,
                self.busy,
                self.scim_running(),
                self.app_icon.as_ref(),
                ui,
                layer,
            ));
        }
        if !cfg!(target_os = "macos") {
            topbar = topbar.child(self.app_menu_button(false, ui, layer));
        }

        let mark = el()
            .key("desktop-auth-mark")
            .size(58.0, 58.0)
            .radius(29.0)
            .center()
            .gradient(hex(0x3b3b3d), hex(0x171719))
            .shadow(5.0, 16.0, Color::BLACK.alpha(0.18))
            .a11y_hidden()
            .child(icon(&icons::GITHUB, 28.0).color(Color::WHITE));

        let mut card = col()
            .key("account-card")
            .role("group")
            .label(format!("{title}. {description}"))
            .w(430.0)
            .px(38.0)
            .py(38.0)
            .items_center()
            .radius(16.0)
            .border(1.0, p.line)
            .fill(p.card)
            .shadow(
                8.0,
                26.0,
                Color::BLACK.alpha(if ui.dark { 0.24 } else { 0.07 }),
            )
            .child(mark)
            .child(
                font_text("DESKTOP PREVIEW", 10.5, BOLD, p.accent, ui)
                    .mt(18.0)
                    .mb(7.0),
            )
            .child(
                font_text(title, 24.0, BOLD, p.strong, ui)
                    .key("account-title")
                    .role("heading")
                    .level(1)
                    .align(rune::Align::Center)
                    .mb(10.0),
            )
            .child(
                font_text(description, 13.0, 400.0, p.muted, ui)
                    .align(rune::Align::Center)
                    .w_full()
                    .wrap(),
            );

        if snapshot.connected {
            if !snapshot.github_login.is_empty() {
                card = card.child(
                    font_text(
                        format!("Signed in as {}", snapshot.github_login),
                        13.0,
                        SEMIBOLD,
                        p.strong,
                        ui,
                    )
                    .key("github-login")
                    .mt(18.0),
                );
            }
            if let Some(url) = &snapshot.public_url {
                card = card.child(
                    col()
                        .key("public-endpoint")
                        .w_full()
                        .mt(14.0)
                        .gap(8.0)
                        .padding(12.0)
                        .radius(7.0)
                        .border(1.0, p.line)
                        .fill(p.soft)
                        .child(font_text("Public URL", 11.5, SEMIBOLD, p.muted, ui))
                        .child(
                            text(url.clone())
                                .key("public-url")
                                .font(ui.mono(12.5, 400.0))
                                .color(p.accent)
                                .w_full()
                                .wrap(),
                        )
                        .child(
                            row().child(
                                Button::new("Copy public URL")
                                    .variant(ButtonVariant::Outline)
                                    .on_press_tx(|s: &mut Workspace, tx: &mut Tx| {
                                        if let Some(url) = &s.tunnel_snapshot.public_url {
                                            tx.copy(url.clone());
                                            s.message = "Public URL copied".into();
                                            s.failed = false;
                                        }
                                    })
                                    .build(k)
                                    .key("copy-public-url"),
                            ),
                        ),
                );
            }
        }

        if !snapshot.enrollment_code.is_empty() {
            card = card.child(
                col()
                    .key("verification")
                    .role("group")
                    .label("Verification code")
                    .mt(18.0)
                    .gap(6.0)
                    .items_center()
                    .child(font_text("Verification code", 12.0, SEMIBOLD, p.muted, ui))
                    .child(
                        text(snapshot.enrollment_code.clone())
                            .key("verification-code")
                            .font(ui.mono(22.0, SEMIBOLD))
                            .color(p.strong),
                    ),
            );
        }

        let error = snapshot.account_error(self.tunnel_service.required());
        match state {
            "authorizing" => {
                if !snapshot.enrollment_url.is_empty() {
                    card = card.child(
                        row().mt(24.0).child(
                            Button::new("Continue with GitHub")
                                .variant(ButtonVariant::Contrast)
                                .disabled(self.account_busy)
                                .on_press_tx(|s: &mut Workspace, tx: &mut Tx| {
                                    match s.tunnel_service.authorization_url() {
                                        Ok(url) => {
                                            if let Err(error) = tx.open_url(&url) {
                                                s.fail(error.to_string());
                                            }
                                        }
                                        Err(error) => s.fail(error.to_string()),
                                    }
                                })
                                .build(k)
                                .key("github-sign-in")
                                .min_w(180.0),
                        ),
                    );
                }
            }
            "failed" => {
                if !error.is_empty() && snapshot.supported {
                    card = card.child(
                        el().w_full()
                            .mt(22.0)
                            .px(12.0)
                            .py(10.0)
                            .radius(7.0)
                            .border(1.0, p.danger.alpha(0.28))
                            .fill(p.danger_soft)
                            .child(account_status("account-error", error, true, ui)),
                    );
                }
                if snapshot.retry_available {
                    card = card.child(
                        row().mt(24.0).child(
                            Button::new("Try again")
                                .variant(ButtonVariant::Contrast)
                                .disabled(self.account_busy)
                                .on_press(|s: &mut Workspace| {
                                    s.message.clear();
                                    s.failed = false;
                                    if let Err(error) = s.tunnel_service.retry() {
                                        s.fail(error.to_string());
                                    }
                                })
                                .build(k)
                                .key("retry-tunnel")
                                .min_w(180.0),
                        ),
                    );
                }
            }
            "unavailable" if locked => {
                if !error.is_empty() {
                    card = card.child(
                        el().w_full()
                            .mt(22.0)
                            .px(12.0)
                            .py(10.0)
                            .radius(7.0)
                            .border(1.0, p.danger.alpha(0.28))
                            .fill(p.danger_soft)
                            .child(account_status("account-error", error, true, ui)),
                    );
                }
            }
            "connecting" => {
                card = card.child(
                    row()
                        .key("desktop-auth-progress")
                        .role("status")
                        .mt(24.0)
                        .gap(9.0)
                        .center_y()
                        .child(Loader::new().size(16.0).color(p.accent).build(k))
                        .child(font_text(
                            "Connecting securely to GitHub…",
                            13.0,
                            400.0,
                            p.muted,
                            ui,
                        )),
                );
            }
            _ => {
                if !error.is_empty() && snapshot.supported {
                    card = card.child(el().w_full().mt(18.0).child(account_status(
                        "account-error",
                        error,
                        true,
                        ui,
                    )));
                }
            }
        }

        if !self.message.is_empty() {
            card = card.child(el().w_full().mt(14.0).child(account_status(
                "account-message",
                self.message.clone(),
                self.failed,
                ui,
            )));
        }

        if !locked || (snapshot.connected && self.tunnel_service.required()) {
            let has_primary_cta = matches!(state, "authorizing" | "failed");
            let mut controls = row().mt(20.0).gap(8.0).center_y();
            if !locked {
                controls = controls.child(
                    Button::new("Back to workspace")
                        .variant(if has_primary_cta {
                            ButtonVariant::Outline
                        } else {
                            ButtonVariant::Contrast
                        })
                        .disabled(self.account_busy)
                        .on_press(|s: &mut Workspace| s.close_account())
                        .build(k)
                        .key("close-account"),
                );
            }
            if snapshot.connected && self.tunnel_service.required() {
                controls = controls.child(
                    Button::new("Sign out / switch account")
                        .variant(ButtonVariant::Ghost)
                        .disabled(self.account_busy || self.busy)
                        .on_press(|s: &mut Workspace| s.sign_out_account())
                        .build(k)
                        .key("sign-out-account"),
                );
            }
            card = card.child(controls);
        }

        card = card.child(
            font_text(
                "GitHub authorization opens in your default browser. scimtest stores an installation key, not your GitHub access token.",
                11.5,
                400.0,
                p.muted,
                ui,
            )
            .align(rune::Align::Center)
            .mt(26.0)
            .w_full()
            .wrap(),
        );

        col()
            .key("account-screen")
            .role("group")
            .label("Account and connection")
            .modal(false, |s: &mut Workspace| s.close_account())
            .focus_return("account-settings")
            .w_full()
            .h_full()
            .fill(p.canvas)
            .child(topbar)
            .child(rule(p))
            .child(
                col()
                    .w_full()
                    .grow(1.0)
                    .min_h(0.0)
                    .padding(24.0)
                    .center()
                    .gap(14.0)
                    .child(card)
                    .child(
                        Button::new("scimtest Help")
                            .variant(ButtonVariant::Ghost)
                            .on_press(|s: &mut Workspace| {
                                let (title, body) = crate::information::about();
                                crate::information::show_message(s.shell.as_ref(), title, body);
                            })
                            .build(k)
                            .key("account-help"),
                    ),
            )
    }

    pub(super) fn sign_out_account(&mut self) {
        if self.account_busy || self.busy {
            return;
        }
        self.message.clear();
        self.failed = false;
        self.account_busy = true;
        let tunnel = self.tunnel_service.clone();
        self.task(async move { tunnel.logout().await }, |s, result, _| {
            s.account_busy = false;
            if let Err(error) = result {
                s.fail(error.to_string());
            }
        });
    }
}
