use std::collections::BTreeSet;

use rune::{Cursor, El, ScrollSpec, TextEdit, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, ScrollBar, TextInput};
use scimtest_core::{
    Error,
    diagnostics::{Snapshot, TrafficEntry},
};

use super::{
    Tab, Workspace,
    view::{Choice, badge_pill, dropdown, empty_card, font_text, rule, status_pill},
};
use crate::theme::{BOLD, MEDIUM, SEMIBOLD, Ui};

pub(super) struct Inspector {
    pub snapshot: Snapshot,
    pub debug: bool,
    pub paused: bool,
    pub filter_query: TextEdit,
    pub filter_kind: &'static str,
    pub open_keys: BTreeSet<String>,
    pub refreshing: bool,
    pub pending: bool,
}

impl Default for Inspector {
    fn default() -> Self {
        Self {
            snapshot: Snapshot::default(),
            debug: false,
            paused: false,
            filter_query: TextEdit::new(""),
            filter_kind: "all",
            open_keys: BTreeSet::new(),
            refreshing: false,
            pending: false,
        }
    }
}

/// Recorded exchanges for the `traffic-sample` preview scene, newest first.
const SAMPLE: [&str; 3] = [
    "===== RP interaction 2026-11-07T11:02:48.104211+00:00 =====
----- request from RP -----
POST /oidc/greendale/token HTTP/1.1
authorization: [redacted]
content-type: application/x-www-form-urlencoded
host: 127.0.0.1:8080

grant_type=authorization_code&code=[redacted]&redirect_uri=https%3A%2F%2Fportal.greendale.edu%2Fcallback
----- response to RP -----
HTTP 200 OK
cache-control: no-store
content-type: application/json

{
  \"access_token\": \"[redacted]\",
  \"expires_in\": 3600,
  \"id_token\": \"[redacted]\",
  \"token_type\": \"Bearer\"
}
===== end RP interaction =====",
    "===== RP interaction 2026-11-07T11:02:47.512930+00:00 =====
----- request from RP -----
GET /oidc/greendale/authorize?client_id=greendale&response_type=code&scope=openid+email&state=[redacted] HTTP/1.1
host: 127.0.0.1:8080
----- response to RP -----
HTTP 303 See Other
location: https://portal.greendale.edu/callback?code=[redacted]&state=[redacted]
===== end RP interaction =====",
    "===== RP interaction 2026-11-07T11:02:46.626808+00:00 =====
----- request from RP -----
GET /oidc/greendale/.well-known/openid-configuration HTTP/1.1
host: 127.0.0.1:8080
----- response to RP -----
HTTP 200 OK
content-type: application/json

{
  \"issuer\": \"http://127.0.0.1:8080/oidc/greendale\",
  \"authorization_endpoint\": \"http://127.0.0.1:8080/oidc/greendale/authorize\",
  \"token_endpoint\": \"http://127.0.0.1:8080/oidc/greendale/token\"
}
===== end RP interaction =====",
];

const FILTER_OPTIONS: [(&str, &str); 5] = [
    ("all", "All protocols"),
    ("OIDC", "OIDC"),
    ("SAML", "SAML"),
    ("SCIM", "SCIM"),
    ("errors", "Errors (4xx/5xx)"),
];

fn filter_label(kind: &str) -> &'static str {
    FILTER_OPTIONS
        .iter()
        .find(|(value, _)| *value == kind)
        .map(|(_, label)| *label)
        .unwrap_or("All protocols")
}

fn matches_filter(entry: &TrafficEntry, kind: &str, query: &str) -> bool {
    let kind_match = match kind {
        "all" => true,
        "errors" => entry.is_error,
        protocol => entry.protocol == protocol,
    };
    if !kind_match {
        return false;
    }
    if query.is_empty() {
        return true;
    }
    [
        entry.status.as_str(),
        entry.method.as_str(),
        entry.path.as_str(),
        entry.protocol.as_str(),
        entry.time.as_str(),
        entry.raw.as_str(),
    ]
    .iter()
    .any(|field| field.to_ascii_lowercase().contains(query))
}

impl Inspector {
    fn apply_snapshot(&mut self, snapshot: Snapshot) {
        let previous = self.snapshot.parsed_entries();
        let next = snapshot.parsed_entries();

        let open_raws: Vec<&str> = previous
            .iter()
            .filter(|entry| self.open_keys.contains(&entry.key))
            .map(|entry| entry.raw.as_str())
            .collect();

        let mut next_open = BTreeSet::new();
        for entry in &next {
            if self.open_keys.contains(&entry.key) || open_raws.contains(&entry.raw.as_str()) {
                next_open.insert(entry.key.clone());
            }
        }
        if next_open.is_empty()
            && let Some(first) = next.first()
        {
            next_open.insert(first.key.clone());
        }

        self.open_keys = next_open;
        if !snapshot.record {
            self.paused = false;
        }
        self.snapshot = snapshot;
    }
}

impl Workspace {
    pub(super) fn refresh_traffic(&mut self) {
        if self.traffic.paused && self.traffic.snapshot.record {
            return;
        }
        self.force_refresh_traffic();
    }

    fn force_refresh_traffic(&mut self) {
        if self.traffic.refreshing {
            self.traffic.pending = true;
            return;
        }
        self.traffic.refreshing = true;
        self.traffic.pending = false;
        let diagnostics = self.identity.diagnostics();
        self.background(
            move || Ok::<_, Error>((diagnostics.snapshot()?, diagnostics.settings()?.debug)),
            |view, result| {
                view.traffic.refreshing = false;
                match result {
                    Ok((snapshot, debug)) => {
                        if !(view.traffic.paused && snapshot.record) {
                            view.traffic.apply_snapshot(snapshot);
                        }
                        view.traffic.debug = debug;
                    }
                    Err(error) => view.fail(error.to_string()),
                }
                if view.traffic.pending && !(view.traffic.paused && view.traffic.snapshot.record) {
                    view.force_refresh_traffic();
                }
            },
        );
    }

    /// Opens the Traffic page on sample exchanges, for previews that run no server.
    pub(super) fn show_traffic_sample(&mut self) {
        self.tab = Tab::Traffic;
        self.traffic.apply_snapshot(Snapshot {
            record: true,
            record_secrets: false,
            entries: SAMPLE.map(String::from).to_vec(),
        });
    }

    pub(super) fn traffic_action(&mut self, action: &'static str) {
        if action == "pause" {
            if !self.traffic.snapshot.record {
                return;
            }
            self.traffic.paused = !self.traffic.paused;
            if !self.traffic.paused {
                self.force_refresh_traffic();
            }
            return;
        }
        let diagnostics = self.identity.diagnostics();
        let result = match action {
            "record" => diagnostics.update(None, Some(!self.traffic.snapshot.record), None),
            "secrets" => {
                diagnostics.update(None, None, Some(!self.traffic.snapshot.record_secrets))
            }
            _ => {
                self.traffic.open_keys.clear();
                diagnostics.clear()
            }
        };
        match result {
            Ok(()) => {
                self.failed = false;
                self.message = if action == "clear" {
                    "Traffic cleared"
                } else {
                    "Traffic settings updated"
                }
                .into();
            }
            Err(error) => self.fail(error.to_string()),
        }
        self.force_refresh_traffic();
    }

    pub(super) fn traffic_inspector(&self, ui: &Ui, layer: &mut Vec<El>) -> El {
        let p = ui.p;
        let k = &ui.k;
        let record_on = self.traffic.snapshot.record;
        let secrets_on = self.traffic.snapshot.record_secrets;
        let paused = record_on && self.traffic.paused;

        let option_row = |id: &'static str,
                          title: &'static str,
                          help: &'static str,
                          checked: bool,
                          disabled: bool| {
            let mut item = row()
                .w_full()
                .px(14.0)
                .py(12.0)
                .gap(10.0)
                .items_start()
                .child(
                    Checkbox::new(checked)
                        .label(title)
                        .hide_label()
                        .disabled(self.busy || disabled)
                        .on_toggle(move |s: &mut Workspace| s.traffic_action(id))
                        .build(k)
                        .key(id),
                )
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(font_text(title, 12.5, SEMIBOLD, p.strong, ui))
                        .child(font_text(help, 11.5, 400.0, p.muted, ui).wrap()),
                );
            if disabled {
                item = item.dim(0.55);
            }
            item
        };

        let mut settings_card = col()
            .key("capture-settings")
            .role("group")
            .label("Capture settings")
            .w_full()
            .radius(11.0)
            .continuous_corners()
            .border(1.0, p.line)
            .fill(p.card)
            .clip_rounded(11.0)
            .child(
                col()
                    .w_full()
                    .gap(2.0)
                    .px(14.0)
                    .py(12.0)
                    .fill(p.soft)
                    .child(font_text("Capture settings", 13.5, SEMIBOLD, p.strong, ui))
                    .child(
                        font_text(
                            "Choose what is retained in this process. Captured entries are cleared when scimtest restarts.",
                            12.0,
                            400.0,
                            p.muted,
                            ui,
                        )
                        .wrap(),
                    ),
            )
            .child(rule(p))
            .child(option_row(
                "record",
                "Record traffic",
                "Capture OIDC, SAML, and SCIM exchanges as they happen.",
                record_on,
                false,
            ))
            .child(rule(p))
            .child(option_row(
                "secrets",
                "Include raw secrets",
                "Credentials, tokens, and assertions may contain sensitive data.",
                secrets_on,
                !record_on,
            ))
            .child(rule(p))
            .child(option_row(
                "pause",
                "Pause auto-refresh",
                if record_on {
                    "Keep the current transcript and reading position in place."
                } else {
                    "Auto-refresh runs while recording is on."
                },
                paused,
                !record_on,
            ));

        if secrets_on {
            settings_card = settings_card.child(rule(p)).child(
                row()
                    .key("traffic-secrets-warning")
                    .role("status")
                    .w_full()
                    .px(14.0)
                    .py(9.0)
                    .fill(p.warn_soft)
                    .child(
                        font_text(
                            "Raw secrets are being recorded. Turn this off when you are done debugging.",
                            12.0,
                            MEDIUM,
                            p.warn,
                            ui,
                        )
                        .wrap(),
                    ),
            );
        }

        let entries = self.traffic.snapshot.parsed_entries();
        let query = self.traffic.filter_query.text.trim().to_ascii_lowercase();
        let filtered: Vec<&TrafficEntry> = entries
            .iter()
            .filter(|entry| matches_filter(entry, self.traffic.filter_kind, &query))
            .collect();

        let stream_subtitle = if record_on {
            if paused {
                "Newest first · paused"
            } else {
                "Newest first · live"
            }
        } else {
            "Newest first"
        };

        let mut stream_header = row().w_full().gap(16.0).items_end().child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(font_text("Recent exchanges", 16.0, BOLD, p.strong, ui))
                .child(font_text(stream_subtitle, 12.0, 400.0, p.muted, ui)),
        );

        if !entries.is_empty() {
            let kind_choices = FILTER_OPTIONS
                .into_iter()
                .map(|(value, label)| {
                    Choice::new(label, move |s: &mut Workspace| {
                        s.traffic.filter_kind = value;
                    })
                    .checked(self.traffic.filter_kind == value)
                })
                .collect();
            stream_header = stream_header.child(
                row()
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        TextInput::new(&self.traffic.filter_query)
                            .label("Filter traffic")
                            .placeholder("Filter path or payload…")
                            .width(Some(200.0))
                            .on_edit(|s: &mut Workspace| &mut s.traffic.filter_query)
                            .build(k)
                            .key("traffic-filter-query"),
                    )
                    .child(
                        dropdown(
                            self,
                            "traffic-filter-kind",
                            filter_label(self.traffic.filter_kind),
                            Some(165.0),
                            false,
                            kind_choices,
                            ui,
                            layer,
                        )
                        .label("Filter traffic by protocol or error"),
                    )
                    .child(
                        Button::new("Clear traffic")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Large)
                            .disabled(self.busy)
                            .on_press(|s: &mut Workspace| s.traffic_action("clear"))
                            .build(k)
                            .key("clear-traffic"),
                    ),
            );
        }

        let mut list = col().key("traffic-list").w_full().gap(10.0);
        if entries.is_empty() {
            list = list.child(empty_card(
                "traffic-empty",
                "No traffic recorded yet",
                if record_on {
                    "Run a sign-in flow and the exchange will appear here."
                } else {
                    "Turn on recording, then run a sign-in flow."
                },
                None,
                ui,
            ));
        } else if filtered.is_empty() {
            list = list.child(empty_card(
                "traffic-filter-empty",
                "No matching exchanges",
                "Adjust your search or protocol filter.",
                None,
                ui,
            ));
        } else {
            for (index, entry) in filtered.iter().enumerate() {
                let is_open = self.traffic.open_keys.contains(&entry.key);
                let toggle_key = entry.key.clone();
                let mut left = row().grow(1.0).min_w(0.0).gap(8.0).center_y();
                if !entry.status.is_empty() {
                    left = left.child(status_pill(
                        entry.status.clone(),
                        if entry.is_error { p.danger } else { p.success },
                        ui,
                    ));
                }
                left = left
                    .child(
                        text(entry.method.clone())
                            .font(ui.mono(12.5, BOLD))
                            .color(p.strong),
                    )
                    .child(
                        text(entry.path.clone())
                            .font(ui.mono(12.5, 400.0))
                            .color(p.text)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    );

                let mut meta = row().gap(8.0).center_y().child(badge_pill(
                    entry.protocol.clone(),
                    p.fill_subtle,
                    p.strong,
                    None,
                    ui,
                ));
                if !entry.time.is_empty() {
                    meta = meta.child(
                        text(entry.time.clone())
                            .font(ui.mono(11.5, 400.0))
                            .color(p.muted),
                    );
                }

                let mut card = col()
                    .key(format!("traffic-entry-{index}"))
                    .role("group")
                    .label(format!("{} {} {}", entry.status, entry.method, entry.path))
                    .w_full()
                    .radius(11.0)
                    .continuous_corners()
                    .border(1.0, p.line)
                    .fill(p.card)
                    .clip_rounded(11.0)
                    .child(
                        row()
                            .key("summary")
                            .role("button")
                            .label(format!("{} {} {}", entry.status, entry.method, entry.path))
                            .expanded(is_open)
                            .focusable(true)
                            .w_full()
                            .px(14.0)
                            .py(10.0)
                            .gap(12.0)
                            .center_y()
                            .hover(p.hover_row)
                            .cursor(Cursor::Pointer)
                            .child(left)
                            .child(meta)
                            .on_press(move |s: &mut Workspace| {
                                if !s.traffic.open_keys.remove(&toggle_key) {
                                    s.traffic.open_keys.insert(toggle_key.clone());
                                }
                            }),
                    );

                if is_open {
                    let raw = entry.raw.clone();
                    let raw_for_lab = entry.raw.clone();
                    card = card.child(rule(p)).child(
                        col()
                            .w_full()
                            .px(14.0)
                            .pt(10.0)
                            .pb(14.0)
                            .gap(8.0)
                            .child(
                                row()
                                    .w_full()
                                    .gap(8.0)
                                    .center_y()
                                    .child(
                                        font_text("Raw exchange", 11.5, 400.0, p.muted, ui)
                                            .grow(1.0),
                                    )
                                    .child(
                                        Button::new("Open in Lab")
                                            .variant(ButtonVariant::Ghost)
                                            .control_size(ControlSize::Small)
                                            .on_press(move |s: &mut Workspace| {
                                                s.open_in_lab(raw_for_lab.clone())
                                            })
                                            .build(k)
                                            .key("traffic-open-lab"),
                                    )
                                    .child(
                                        Button::new("Copy")
                                            .variant(ButtonVariant::Outline)
                                            .control_size(ControlSize::Small)
                                            .on_press_tx(move |s: &mut Workspace, tx: &mut Tx| {
                                                tx.copy(raw.clone());
                                                s.message = "Copied to clipboard".into();
                                                s.failed = false;
                                            })
                                            .build(k)
                                            .key("copy-traffic"),
                                    ),
                            )
                            .child(
                                col()
                                    .key("traffic-transcript")
                                    .w_full()
                                    .max_h(520.0)
                                    .padding(14.0)
                                    .radius(7.0)
                                    .border(1.0, p.line)
                                    .fill(p.code_bg)
                                    .scroll(ScrollSpec {
                                        stick_bottom: false,
                                    })
                                    .child(
                                        text(entry.raw.clone())
                                            .key("transcript")
                                            .font(ui.mono(12.0, 400.0).lh(18.0))
                                            .color(p.code_text)
                                            .w_full()
                                            .wrap_anywhere()
                                            .selectable(true),
                                    )
                                    .scroll_bar(k),
                            ),
                    );
                }

                list = list.child(card);
            }
        }

        let body = col()
            .key("traffic")
            .w_full()
            .gap(20.0)
            .pb(20.0)
            .child(settings_card)
            .child(col().w_full().gap(10.0).child(stream_header).child(list));

        col()
            .key("traffic-scroll")
            .w_full()
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(body)
            .scroll_bar(k)
    }
}
