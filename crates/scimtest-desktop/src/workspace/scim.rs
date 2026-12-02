use std::collections::BTreeSet;

use rune::{Cursor, El, ScrollSpec, Tx, col, el, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Dialog, ScrollBar};
use scimtest_core::{
    Error,
    model::Directory,
    scim::{Job, Mode, PlanEntry, PreviewView, Trace},
};

use super::{
    Editor, Tab, Workspace,
    view::{Choice, badge_pill, code_block, dropdown, empty, font_text, rule},
};
use crate::theme::{BOLD, MEDIUM, SEMIBOLD, Ui};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum ScimConfirm {
    ApplyImport,
    Reconcile,
    Reset,
}

#[derive(Default)]
pub(super) struct Inspector {
    pub job: Option<Job>,
    pub plan: Vec<PlanEntry>,
    pub traces: Vec<Trace>,
    pub preview: Option<PreviewView>,
    pub details_open: bool,
    pub confirm: Option<ScimConfirm>,
    pub expanded_envs: BTreeSet<String>,
    pub group_member_limit: usize,
}

fn sync_card(key: impl Into<String>, label: String, ui: &Ui) -> El {
    col()
        .key(key.into())
        .role("group")
        .label(label)
        .w_full()
        .padding(16.0)
        .fill(ui.p.card)
        .radius(11.0)
        .border(1.0, ui.p.line)
}

fn sync_plan_title(plan: &[PlanEntry]) -> String {
    if plan.is_empty() {
        return "Nothing is pending; sync will verify credentials and stop".into();
    }
    const MAX_LINES: usize = 12;
    let mut lines: Vec<String> = plan
        .iter()
        .take(MAX_LINES)
        .map(|entry| {
            format!(
                "{} {} {}",
                entry.operation, entry.resource_type, entry.label
            )
        })
        .collect();
    if plan.len() > MAX_LINES {
        lines.push(format!("… and {} more", plan.len() - MAX_LINES));
    }
    lines.join("\n")
}

fn directory_stats(directory: &Directory) -> (usize, usize, usize, usize) {
    let scim = directory.environment.settings.scim_enabled;
    let users = directory.projected_users();
    let groups = directory.projected_groups();
    let user_count = users.iter().filter(|u| scim || !u.deleted).count();
    let dirty_users = if scim {
        users.iter().filter(|u| u.dirty).count()
    } else {
        0
    };
    let group_count = groups.iter().filter(|g| scim || !g.deleted).count();
    let dirty_groups = if scim {
        groups.iter().filter(|g| g.dirty).count()
    } else {
        0
    };
    (user_count, dirty_users, group_count, dirty_groups)
}

fn link_action(
    key: &'static str,
    label: &'static str,
    disabled: bool,
    press: impl Fn(&mut Workspace) + 'static,
    ui: &Ui,
) -> El {
    let mut item = row()
        .key(key)
        .role("button")
        .label(label)
        .focusable(!disabled)
        .disabled(disabled)
        .cursor(if disabled {
            Cursor::Default
        } else {
            Cursor::Pointer
        })
        .child(font_text(
            label,
            12.5,
            MEDIUM,
            if disabled { ui.p.muted } else { ui.p.accent },
            ui,
        ));
    if !disabled {
        item = item.on_press(press);
    }
    item
}

fn trace_to_operations(traces: &[Trace]) -> Vec<scimtest_core::model::OperationLog> {
    traces
        .iter()
        .map(|trace| scimtest_core::model::OperationLog {
            summary: trace.label.clone(),
            kind: "sync".into(),
            operation: trace.operation.clone(),
            method: trace.method.clone(),
            path: trace.path.clone(),
            request_body: trace.request_body.clone(),
            status: trace.status.clone(),
            response_retry_after: trace.response_retry_after.clone(),
            response_body: trace.response_body.clone(),
            err: trace.err.clone(),
            created_at: trace.created_at.clone(),
            ..Default::default()
        })
        .collect()
}

fn format_trace_text(traces: &[Trace]) -> String {
    if traces.is_empty() {
        return "No SCIM trace captured yet.".into();
    }
    let mut out = Vec::with_capacity(traces.len());
    for trace in traces {
        let mut block = format!(
            "[{}] {} {} {} -> {}",
            trace.created_at,
            trace.operation,
            trace.method,
            trace.path,
            if trace.status.is_empty() {
                "error"
            } else {
                &trace.status
            }
        );
        if !trace.label.is_empty() {
            block.push_str(&format!("\nResource: {}", trace.label));
        }
        if !trace.err.is_empty() {
            block.push_str(&format!("\nError: {}", trace.err));
        }
        if !trace.request_body.is_empty() {
            block.push_str(&format!("\nRequest:\n{}", trace.request_body));
        }
        if !trace.response_body.is_empty() {
            block.push_str(&format!("\nResponse:\n{}", trace.response_body));
        }
        out.push(block);
    }
    out.join("\n\n---\n\n")
}

fn progress_colors(job: &Job, ui: &Ui) -> (rune::Color, rune::Color, rune::Color) {
    let p = ui.p;
    if (job.done && !job.success) || !job.error.is_empty() {
        (p.danger_soft, p.danger.alpha(0.30), p.danger)
    } else if job.rate_limited {
        (p.warn_soft, p.warn_border, p.warn)
    } else if job.done && job.success {
        (p.success_soft, p.success.alpha(0.30), p.success)
    } else {
        (p.soft, p.line, p.accent)
    }
}

fn progress_bar(job: &Job, fill: rune::Color, ui: &Ui) -> El {
    el().key("scim-progress")
        .role("progressbar")
        .label("SCIM sync progress")
        .range_value(job.percent as f64, 0.0, 100.0)
        .w_full()
        .h(8.0)
        .radius(999.0)
        .fill(ui.p.fill_subtle)
        .clip_rounded(999.0)
        .child(
            el().h_full()
                .w_frac(job.percent.min(100) as f32 / 100.0)
                .fill(fill),
        )
}

impl Workspace {
    pub(super) fn scim_running(&self) -> bool {
        self.scim_view.job.as_ref().is_some_and(|job| job.running)
    }

    pub(super) fn refresh_scim(&mut self) {
        if self.busy || self.scim_refreshing {
            self.scim_refresh_pending = true;
            return;
        }
        let Some(id) = self.selected.clone() else {
            return;
        };
        self.scim_refresh_pending = false;
        let service = self.scim_service.clone();
        let store = self.store.clone();
        let request_id = id.clone();
        self.scim_refreshing = true;
        self.background(
            move || {
                let directory = store.directory(&request_id)?;
                let job = service.status(&request_id, 0)?;
                let traces = service.traces(&request_id)?;
                let preview = match service.import_preview(&request_id) {
                    Ok(value) => Some(value),
                    Err(Error::NotFound(_)) => None,
                    Err(error) => return Err(error),
                };
                Ok::<_, Error>((job, scimtest_core::scim::plan(&directory), traces, preview))
            },
            move |view, result| {
                view.scim_refreshing = false;
                if view.selected.as_ref() == Some(&id) {
                    match result {
                        Ok((job, plan, traces, preview)) => {
                            if let Some(job) = &job
                                && job.done
                                && view
                                    .scim_view
                                    .job
                                    .as_ref()
                                    .is_none_or(|previous| previous.id != job.id || !previous.done)
                            {
                                view.message = job.message.clone();
                                view.failed = !job.success;
                            }
                            view.scim_view.job = job;
                            view.scim_view.plan = plan;
                            view.scim_view.traces = traces;
                            view.scim_view.preview = preview;
                        }
                        Err(error) => view.fail(error.to_string()),
                    }
                }
                if view.scim_refresh_pending && !view.busy {
                    view.refresh_scim();
                }
            },
        );
    }

    pub(super) fn scim_action(&mut self, action: &'static str, target: Option<(String, String)>) {
        if self.busy {
            return;
        }
        let Some(id) = self.selected.clone() else {
            return;
        };
        self.open_menu = None;
        self.scim_view.confirm = None;
        let service = self.scim_service.clone();
        let store = self.store.clone();
        let request_id = id.clone();
        self.busy = true;
        self.task(
            async move {
                let id = request_id;
                let message = match action {
                    "sync" => service.start(&id, Mode::Sync)?.message,
                    "reconcile" => service.start(&id, Mode::Reconcile)?.message,
                    "push" => {
                        let (resource_type, resource_id) = target
                            .ok_or_else(|| Error::Validation("select a resource to push".into()))?;
                        service
                            .start(
                                &id,
                                Mode::Push {
                                    resource_type,
                                    resource_id,
                                },
                            )?
                            .message
                    }
                    "cancel" => {
                        service.cancel(&id)?;
                        "Stopping sync".into()
                    }
                    "discover" => {
                        let (patch, filter) = service.discover(id.clone(), true).await?;
                        format!(
                            "SCIM capabilities: PATCH {}; filters {}",
                            if patch { "supported" } else { "unavailable" },
                            if filter { "supported" } else { "unavailable" }
                        )
                    }
                    "test" => {
                        service.discover(id.clone(), false).await?;
                        "SCIM connection succeeded".into()
                    }
                    "preview" => {
                        service.preview_import(id.clone()).await?;
                        "Import preview ready".into()
                    }
                    "apply" => service.apply_import(&id)?,
                    "reset" => {
                        let (users, groups) = store.reset_scim(&id)?;
                        format!("Reset remote tracking for {users} users and {groups} groups")
                    }
                    _ => return Err(Error::Validation("unknown SCIM action".into())),
                };
                Ok::<_, Error>(message)
            },
            move |view, result, _| {
                view.busy = false;
                if view.selected.as_ref() != Some(&id) {
                    return;
                }
                let ok = result.is_ok();
                match result {
                    Ok(message) => {
                        view.message = message;
                        view.failed = false;
                    }
                    Err(error) => view.fail(error.to_string()),
                }
                view.refresh_scim();
                // Keep progress and completion synced on Users/Groups tabs even when the
                // workspace watcher only listens on Tab::Scim.
                if ok && matches!(action, "sync" | "reconcile" | "push") && view.tab != Tab::Scim {
                    let service = view.scim_service.clone();
                    let lander = view.lander.clone();
                    let watch_id = id.clone();
                    view.spawn_future(async move {
                        let mut changes = service.subscribe();
                        loop {
                            let running = service
                                .status(&watch_id, 0)
                                .ok()
                                .flatten()
                                .is_some_and(|job| job.running);
                            if !running {
                                lander.send(|v, _| {
                                    v.refresh_scim();
                                    true
                                });
                                break;
                            }
                            if changes.changed().await.is_err() {
                                break;
                            }
                            lander.send(|v, _| {
                                v.refresh_scim();
                                true
                            });
                        }
                    });
                }
            },
        );
    }

    pub(super) fn show_scim_trace(&mut self) {
        self.scim_view.details_open = false;
        let entries = trace_to_operations(&self.scim_view.traces);
        self.open_editor(Editor::History {
            noun: "",
            name: "SCIM trace".into(),
            entries,
            expanded: Default::default(),
        });
    }

    /// Action bar, sync lock hint, and inline sync progress bar shown on Users and Groups when SCIM is enabled.
    pub(super) fn scim_actionbar(&self, ui: &Ui, layer: &mut Vec<El>) -> Option<El> {
        if !matches!(self.tab, Tab::Users | Tab::Groups) {
            return None;
        }
        let directory = self.directory()?;
        if !directory.environment.settings.scim_enabled {
            return None;
        }
        let k = &ui.k;
        let p = ui.p;
        let running = self.scim_running();
        let disabled = self.busy || running;

        let plan = scimtest_core::scim::plan(directory);
        let dirty_count = plan.len();
        let sync_label = if dirty_count > 0 {
            format!("Sync pending changes ({dirty_count})")
        } else {
            "Sync pending changes".into()
        };
        let sync_btn = Button::new(sync_label)
            .variant(if dirty_count > 0 {
                ButtonVariant::Contrast
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Regular)
            .help(sync_plan_title(&plan))
            .disabled(disabled)
            .on_press(|s: &mut Workspace| s.scim_action("sync", None))
            .build(k)
            .key("scim-sync");

        let import_btn = if let Some(preview) = &self.scim_view.preview {
            Button::new(format!(
                "Apply import (+{} ~{} -{})",
                preview.added, preview.updated, preview.removed
            ))
            .variant(ButtonVariant::Contrast)
            .control_size(ControlSize::Regular)
            .disabled(disabled)
            .on_press(|s: &mut Workspace| s.scim_view.confirm = Some(ScimConfirm::ApplyImport))
            .build(k)
            .key("scim-apply-import")
        } else {
            Button::new("Preview remote import")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Regular)
                .disabled(disabled)
                .on_press(|s: &mut Workspace| s.scim_action("preview", None))
                .build(k)
                .key("scim-preview-import")
        };

        let more_choices = vec![
            Choice::new("Reconcile", |s: &mut Workspace| {
                s.scim_view.confirm = Some(ScimConfirm::Reconcile);
            }),
            Choice::new("Reset sync state", |s: &mut Workspace| {
                s.scim_view.confirm = Some(ScimConfirm::Reset);
            }),
        ];
        let more_menu = dropdown(
            self,
            "scim-more",
            "More SCIM",
            None,
            disabled,
            more_choices,
            ui,
            layer,
        );

        let mut bar = row()
            .key("scim-actionbar")
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(sync_btn)
            .child(import_btn)
            .child(more_menu);

        let has_trace = !self.scim_view.traces.is_empty()
            || self
                .scim_view
                .job
                .as_ref()
                .is_some_and(|job| job.trace_available);
        if has_trace {
            bar = bar.child(
                Button::new("View trace")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Regular)
                    .disabled(self.busy)
                    .on_press(|s: &mut Workspace| s.show_scim_trace())
                    .build(k)
                    .key("scim-trace"),
            );
        }

        let (users, dirty_users, groups, dirty_groups) = directory_stats(directory);
        let mut stats = row()
            .key("scim-stats")
            .gap(4.0)
            .center_y()
            .child(font_text(users.to_string(), 12.5, SEMIBOLD, p.strong, ui))
            .child(font_text("users", 12.5, 400.0, p.muted, ui));
        if dirty_users > 0 {
            stats = stats
                .child(font_text("·", 12.5, 400.0, p.muted_2, ui))
                .child(font_text(
                    format!("{dirty_users} dirty"),
                    12.5,
                    MEDIUM,
                    p.warn,
                    ui,
                ));
        }
        stats = stats
            .child(font_text("·", 12.5, 400.0, p.muted_2, ui))
            .child(font_text(groups.to_string(), 12.5, SEMIBOLD, p.strong, ui))
            .child(font_text("groups", 12.5, 400.0, p.muted, ui));
        if dirty_groups > 0 {
            stats = stats
                .child(font_text("·", 12.5, 400.0, p.muted_2, ui))
                .child(font_text(
                    format!("{dirty_groups} dirty"),
                    12.5,
                    MEDIUM,
                    p.warn,
                    ui,
                ));
        }
        bar = bar.child(el().grow(1.0)).child(stats);

        let mut stack = col().key("scim-controls").w_full().gap(10.0).child(bar);
        if running {
            stack = stack.child(
                font_text(
                    "Directory edits are paused while a sync is running.",
                    11.5,
                    400.0,
                    p.muted,
                    ui,
                )
                .key("sync-lock-banner"),
            );
        }
        if let Some(job) = &self.scim_view.job {
            stack = stack.child(self.sync_progress_card(job, ui));
        }
        Some(stack)
    }

    fn sync_progress_card(&self, job: &Job, ui: &Ui) -> El {
        let p = ui.p;
        let (bg, border, fill) = progress_colors(job, ui);
        let mut actions = row().gap(10.0).center_y().child(link_action(
            "sync-details-open",
            "View details",
            false,
            |s: &mut Workspace| s.scim_view.details_open = true,
            ui,
        ));
        if job.running {
            actions = actions.child(link_action(
                "sync-cancel",
                "Cancel",
                self.busy,
                |s: &mut Workspace| s.scim_action("cancel", None),
                ui,
            ));
        }
        if job.trace_available || !self.scim_view.traces.is_empty() {
            actions = actions.child(link_action(
                "sync-progress-trace",
                "View trace",
                self.busy,
                |s: &mut Workspace| s.show_scim_trace(),
                ui,
            ));
        }

        col()
            .key("sync-progress")
            .role("status")
            .w_full()
            .gap(7.0)
            .px(14.0)
            .py(12.0)
            .radius(11.0)
            .border(1.0, border)
            .fill(bg)
            .child(
                row()
                    .w_full()
                    .gap(12.0)
                    .center_y()
                    .child(
                        font_text(job.message.clone(), 12.5, SEMIBOLD, p.strong, ui)
                            .key("job-message")
                            .grow(1.0)
                            .min_w(0.0)
                            .truncate(),
                    )
                    .child(
                        text(format!("{} / {}", job.processed, job.total))
                            .key("job-count")
                            .font(ui.mono(12.0, 400.0))
                            .color(p.muted),
                    ),
            )
            .child(progress_bar(job, fill, ui))
            .child(
                row()
                    .w_full()
                    .gap(12.0)
                    .center_y()
                    .child(
                        font_text(job.current.clone(), 12.5, 400.0, p.muted, ui)
                            .key("job-current")
                            .grow(1.0)
                            .min_w(0.0)
                            .truncate(),
                    )
                    .child(actions),
            )
    }

    /// Renders the Sync Details modal and any pending SCIM confirmation dialog.
    pub(super) fn sync_details_modal(&self, ui: &Ui, layer: &mut Vec<El>) {
        let p = ui.p;
        let k = &ui.k;
        let env_name = self
            .directory()
            .map(|directory| directory.environment.name.clone())
            .unwrap_or_default();

        if self.scim_view.details_open {
            let job = self.scim_view.job.clone().unwrap_or_else(|| Job {
                message: "Ready to sync".into(),
                ..Default::default()
            });
            let (bg, border, fill) = progress_colors(&job, ui);
            let remaining = job.total.saturating_sub(job.processed);
            let mut list = col().key("sync-activity-list").w_full();
            if job.events.is_empty() {
                list = list.child(
                    font_text(
                        "Operations will appear here as they start.",
                        13.0,
                        400.0,
                        p.muted,
                        ui,
                    )
                    .key("sync-activity-empty")
                    .w_full()
                    .padding(24.0),
                );
            } else {
                for (index, event) in job.events.iter().enumerate().rev() {
                    let (pill_bg, pill_fg) = match event.phase.as_str() {
                        "running" => (p.accent.alpha(0.14), p.accent),
                        "done" => (p.success_soft, p.success),
                        "failed" => (p.danger_soft, p.danger),
                        "waiting" => (p.warn_soft, p.warn),
                        _ => (p.soft, p.muted),
                    };
                    let mut entry = col()
                        .key(format!("sync-activity-row-{index}"))
                        .w_full()
                        .gap(4.0)
                        .px(12.0)
                        .py(10.0)
                        .child(
                            row()
                                .w_full()
                                .gap(12.0)
                                .center_y()
                                .child(
                                    font_text(
                                        format!("{} {}", event.operation, event.label),
                                        13.0,
                                        MEDIUM,
                                        p.strong,
                                        ui,
                                    )
                                    .grow(1.0)
                                    .min_w(0.0)
                                    .truncate(),
                                )
                                .child(badge_pill(event.phase.clone(), pill_bg, pill_fg, None, ui)),
                        );
                    if !event.detail.is_empty() {
                        entry = entry.child(
                            font_text(event.detail.clone(), 12.0, 400.0, p.muted, ui).wrap(),
                        );
                    }
                    list = list.child(entry).child(rule(p));
                }
            }

            let mut footer = row()
                .key("sync-details-footer")
                .w_full()
                .gap(8.0)
                .px(18.0)
                .py(12.0)
                .fill(p.soft)
                .center_y();
            if job.trace_available || !self.scim_view.traces.is_empty() {
                footer = footer.child(link_action(
                    "sync-modal-trace",
                    "View trace",
                    self.busy,
                    |s: &mut Workspace| s.show_scim_trace(),
                    ui,
                ));
            }
            footer = footer.child(el().grow(1.0));
            if job.running {
                footer = footer.child(
                    Button::new("Cancel sync")
                        .variant(ButtonVariant::Danger)
                        .disabled(self.busy)
                        .on_press(|s: &mut Workspace| s.scim_action("cancel", None))
                        .build(k)
                        .key("sync-modal-cancel"),
                );
            }
            footer = footer.child(
                Button::new("Close")
                    .variant(ButtonVariant::Outline)
                    .on_press(|s: &mut Workspace| s.scim_view.details_open = false)
                    .build(k)
                    .key("sync-details-close"),
            );

            let body = col()
                .key("sync-details-body")
                .w_full()
                .min_h(0.0)
                .gap(14.0)
                .padding(18.0)
                .child(
                    col()
                        .w_full()
                        .gap(7.0)
                        .px(14.0)
                        .py(12.0)
                        .radius(9.0)
                        .border(1.0, border)
                        .fill(bg)
                        .child(
                            row()
                                .w_full()
                                .gap(12.0)
                                .center_y()
                                .child(
                                    font_text(job.message.clone(), 12.5, SEMIBOLD, p.strong, ui)
                                        .grow(1.0)
                                        .min_w(0.0)
                                        .truncate(),
                                )
                                .child(
                                    text(format!("{} / {}", job.processed, job.total))
                                        .font(ui.mono(12.0, 400.0))
                                        .color(p.muted),
                                ),
                        )
                        .child(progress_bar(&job, fill, ui)),
                )
                .child(
                    row()
                        .w_full()
                        .justify_between()
                        .child(font_text(
                            if job.total == 0 && job.events.is_empty() {
                                "No operations started".to_owned()
                            } else {
                                format!("{} completed", job.processed)
                            },
                            12.5,
                            400.0,
                            p.muted,
                            ui,
                        ))
                        .child(font_text(
                            format!("{remaining} remaining"),
                            12.5,
                            400.0,
                            p.muted,
                            ui,
                        )),
                )
                .child(
                    col()
                        .w_full()
                        .min_h(0.0)
                        .max_h(320.0)
                        .radius(6.0)
                        .border(1.0, p.line)
                        .fill(p.card)
                        .clip_rounded(6.0)
                        .scroll(ScrollSpec {
                            stick_bottom: false,
                        })
                        .child(list)
                        .scroll_bar(k),
                );

            Dialog::new("sync-details", "Sync details")
                .open(true)
                .description(env_name.clone())
                .width(760.0)
                .fit()
                .on_close(|s: &mut Workspace| s.scim_view.details_open = false)
                .child(rule(p))
                .child(body)
                .child(rule(p))
                .child(footer)
                .build(k, layer);
        }

        if let Some(confirm) = self.scim_view.confirm {
            let (title, body_text, confirm_label, action, danger) = match confirm {
                ScimConfirm::ApplyImport => (
                    "Apply import",
                    format!(
                        "Apply this cached import preview? This replaces the directory in {env_name}."
                    ),
                    "Apply import",
                    "apply",
                    false,
                ),
                ScimConfirm::Reconcile => (
                    "Reconcile remote directory",
                    format!(
                        "Reconcile {env_name}? This creates, updates, and deletes resources on the remote SCIM server to match the local directory."
                    ),
                    "Reconcile",
                    "reconcile",
                    false,
                ),
                ScimConfirm::Reset => (
                    "Reset sync state",
                    format!(
                        "Reset sync state for {env_name}? This clears its remote IDs and marks its users and groups dirty."
                    ),
                    "Reset sync state",
                    "reset",
                    true,
                ),
            };
            Dialog::new("scim-confirm", title)
                .open(true)
                .width(440.0)
                .fit()
                .on_close(|s: &mut Workspace| s.scim_view.confirm = None)
                .child(rule(p))
                .child(
                    col()
                        .w_full()
                        .padding(18.0)
                        .child(font_text(body_text, 13.0, 400.0, p.text, ui).wrap()),
                )
                .child(rule(p))
                .child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .px(18.0)
                        .py(14.0)
                        .justify_end()
                        .child(
                            Button::new("Cancel")
                                .variant(ButtonVariant::Ghost)
                                .on_press(|s: &mut Workspace| s.scim_view.confirm = None)
                                .build(k)
                                .key("scim-confirm-cancel"),
                        )
                        .child(
                            Button::new(confirm_label)
                                .variant(if danger {
                                    ButtonVariant::Danger
                                } else {
                                    ButtonVariant::Contrast
                                })
                                .disabled(self.busy)
                                .on_press(move |s: &mut Workspace| s.scim_action(action, None))
                                .build(k)
                                .key("scim-confirm-ok")
                                .default_button(),
                        ),
                )
                .build(k, layer);
        }
    }

    /// Standalone sync trace panel body (`Last sync trace`), usable from `WorkspacePanel::SyncTrace`.
    #[allow(dead_code)]
    pub(super) fn sync_trace_panel(&self, ui: &Ui) -> El {
        let p = ui.p;
        let k = &ui.k;
        let content = format_trace_text(&self.scim_view.traces);
        let copy_value = content.clone();
        col()
            .key("sync-trace-body")
            .w_full()
            .min_h(0.0)
            .gap(12.0)
            .padding(20.0)
            .child(
                row()
                    .w_full()
                    .justify_between()
                    .center_y()
                    .child(
                        font_text(
                            format!("{} trace entries", self.scim_view.traces.len()),
                            12.5,
                            BOLD,
                            p.muted,
                            ui,
                        )
                        .key("trace-count"),
                    )
                    .child(
                        Button::new("Copy trace")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut Workspace, tx: &mut Tx| {
                                tx.copy(copy_value.clone());
                                s.message = "Sync trace copied".into();
                                s.failed = false;
                            })
                            .build(k)
                            .key("copy-trace"),
                    ),
            )
            .child(
                col()
                    .w_full()
                    .min_h(0.0)
                    .shrink()
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(code_block("trace-payload", content, ui))
                    .scroll_bar(k),
            )
    }

    pub(super) fn scim_inspector(&self, ui: &Ui, _layer: &mut Vec<El>) -> El {
        let k = &ui.k;
        let p = ui.p;
        let running = self.scim_running();
        let mut controls = row().gap(8.0).center_y();
        for (action, label) in [
            ("reconcile", "Reconcile all"),
            ("discover", "Discover capabilities"),
            ("test", "Test connection"),
            ("preview", "Preview remote import"),
            ("reset", "Reset tracking"),
        ] {
            controls = controls.child(
                Button::new(label)
                    .disabled(self.busy || running)
                    .on_press(move |s: &mut Workspace| s.scim_action(action, None))
                    .build(k)
                    .key(action),
            );
        }
        controls = controls.child(
            Button::new("Cancel")
                .disabled(self.busy || !running)
                .on_press(|s: &mut Workspace| s.scim_action("cancel", None))
                .build(k)
                .key("cancel-sync"),
        );
        let mut body = col().key("scim-body").w_full().gap(16.0).child(controls);
        if let Some(job) = &self.scim_view.job {
            let mut panel = sync_card(
                "scim-job",
                format!(
                    "SCIM job: {} of {} processed, {} percent. {}",
                    job.processed, job.total, job.percent, job.message
                ),
                ui,
            )
            .gap(8.0)
            .child(
                row()
                    .w_full()
                    .gap(12.0)
                    .center_y()
                    .child(
                        font_text(
                            if job.running {
                                "Sync running"
                            } else if job.success {
                                "Sync completed"
                            } else {
                                "Sync stopped"
                            },
                            13.0,
                            SEMIBOLD,
                            p.text,
                            ui,
                        )
                        .key("job-title")
                        .grow(1.0),
                    )
                    .child(font_text(
                        format!("{} / {} · {}%", job.processed, job.total, job.percent),
                        13.0,
                        400.0,
                        p.text,
                        ui,
                    )),
            )
            .child(progress_bar(
                job,
                if job.done && !job.success {
                    p.danger
                } else {
                    p.accent
                },
                ui,
            ))
            .child(
                font_text(job.message.clone(), 13.0, 400.0, p.text, ui)
                    .key("job-message")
                    .wrap(),
            );
            if !job.current.is_empty() {
                panel = panel.child(
                    font_text(job.current.clone(), 13.0, 400.0, p.muted, ui)
                        .key("job-current")
                        .wrap(),
                );
            }
            body = body.child(panel);
        }
        if let Some(preview) = &self.scim_view.preview {
            body = body.child(
                sync_card(
                    "scim-import-preview",
                    format!(
                        "Remote import preview: {} added, {} updated, {} removed. {}",
                        preview.added, preview.updated, preview.removed, preview.status
                    ),
                    ui,
                )
                .gap(12.0)
                .child(font_text(
                    "Remote import preview",
                    13.0,
                    SEMIBOLD,
                    p.text,
                    ui,
                ))
                .child(font_text(
                    format!(
                        "{} added · {} updated · {} removed",
                        preview.added, preview.updated, preview.removed
                    ),
                    13.0,
                    400.0,
                    p.text,
                    ui,
                ))
                .child(font_text(preview.status.clone(), 13.0, 400.0, p.muted, ui).wrap())
                .child(
                    Button::new("Apply remote directory")
                        .variant(ButtonVariant::Contrast)
                        .disabled(self.busy || running)
                        .on_press(|s: &mut Workspace| s.scim_action("apply", None))
                        .build(k)
                        .key("apply-scim-import"),
                ),
            );
        }
        body = body.child(
            row()
                .w_full()
                .gap(12.0)
                .center_y()
                .child(font_text("Pending changes", 13.0, SEMIBOLD, p.text, ui).grow(1.0))
                .child(
                    Button::new("Refresh")
                        .variant(ButtonVariant::Ghost)
                        .disabled(self.busy)
                        .on_press(|s: &mut Workspace| s.refresh_scim())
                        .build(k)
                        .key("refresh-scim"),
                )
                .child(
                    Button::new("View request trace")
                        .variant(ButtonVariant::Ghost)
                        .disabled(self.scim_view.traces.is_empty())
                        .on_press(|s: &mut Workspace| s.show_scim_trace())
                        .build(k)
                        .key("scim-trace"),
                ),
        );
        if self.scim_view.plan.is_empty() {
            body = body.child(
                empty(
                    "No pending changes. Reconcile to check the remote directory for drift.",
                    ui,
                )
                .key("scim-plan-empty"),
            );
        }
        let mut plan = col().key("scim-plan").w_full().gap(8.0);
        for entry in &self.scim_view.plan {
            let target = (entry.resource_type.clone(), entry.resource_id.clone());
            plan = plan.child(
                row()
                    .key(format!(
                        "change-{}-{}",
                        entry.resource_type, entry.resource_id
                    ))
                    .role("group")
                    .label(format!(
                        "{} {}: {}",
                        entry.operation, entry.resource_type, entry.label
                    ))
                    .w_full()
                    .gap(16.0)
                    .padding(12.0)
                    .center_y()
                    .fill(p.card)
                    .radius(6.0)
                    .child(
                        font_text(entry.operation.clone(), 13.0, 400.0, p.accent, ui)
                            .w(72.0)
                            .truncate(),
                    )
                    .child(
                        font_text(entry.resource_type.clone(), 13.0, 400.0, p.muted, ui)
                            .w(54.0)
                            .truncate(),
                    )
                    .child(
                        font_text(entry.label.clone(), 13.0, 400.0, p.text, ui)
                            .grow(1.0)
                            .min_w(0.0)
                            .truncate(),
                    )
                    .child(
                        Button::new("Push")
                            .variant(ButtonVariant::Ghost)
                            .disabled(self.busy || running)
                            .on_press(move |s: &mut Workspace| {
                                s.scim_action("push", Some(target.clone()))
                            })
                            .build(k)
                            .label(format!("Push {} to SCIM", entry.label))
                            .key("push-resource"),
                    ),
            );
        }
        if !self.scim_view.plan.is_empty() {
            body = body.child(plan);
        }
        if let Some(job) = &self.scim_view.job {
            body = body.child(font_text("Progress", 13.0, SEMIBOLD, p.text, ui).pt(12.0));
            let mut events = col().key("scim-events").w_full();
            for (index, event) in job.events.iter().enumerate().rev().take(100) {
                let mut item = col()
                    .key(format!("scim-event-{index}"))
                    .role("group")
                    .label(format!(
                        "{} {}: {}. {}",
                        event.operation, event.label, event.phase, event.detail
                    ))
                    .w_full()
                    .gap(4.0)
                    .padding(12.0)
                    .child(
                        font_text(
                            format!("{} · {} · {}", event.operation, event.label, event.phase),
                            13.0,
                            400.0,
                            p.text,
                            ui,
                        )
                        .wrap(),
                    );
                if !event.detail.is_empty() {
                    item = item
                        .child(font_text(event.detail.clone(), 13.0, 400.0, p.muted, ui).wrap());
                }
                events = events.child(item).child(rule(p));
            }
            body = body.child(events);
        }
        col()
            .key("scim-scroll")
            .w_full()
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(body)
    }
}
