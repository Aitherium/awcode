//! Native GPUI Aitherium Obsidian Secondary Side Bar (`Part::AuxiliaryBar`).
//!
//! Zero WebView dependency — renders natively on awnix (Hyprland/Wayland),
//! Windows, and macOS using gpui-fast Retained Mode. All network I/O runs off
//! the GPUI main thread via `cx.background_spawn` and returns results through
//! `cx.spawn` before calling `self.notify_auxiliary_bar(cx)` so only the
//! secondary side bar redraws.

use aither::{
    AitherClient, ChatTurnRequest, DEFAULT_APP_URL, DEFAULT_FLAGSHIP_MODEL, FusionRequest,
    PillarKind, SixPillarsState, is_http_url,
};
use gpui::{
    AnyElement, AppContext, Context, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled, Window, div, px, rgb, rgba,
};

use super::Workbench;
use super::layout::Part;
use crate::commands::Outcome;

const OBSIDIAN_BG: u32 = 0x07080B;
const OBSIDIAN_CARD: u32 = 0x0C0E13;
const EMERALD: u32 = 0x10B981;
const CYAN: u32 = 0x00E5FF;
const TEXT_PRIMARY: u32 = 0xF8FAFC;
const TEXT_MUTED: u32 = 0x94A3B8;
const MAX_SIDEBAR_ENTRIES: usize = 64;
const VISIBLE_SIDEBAR_ENTRIES: usize = 12;

#[derive(Debug, Clone)]
pub(super) struct SidebarEntry {
    pub role: String,
    pub body: String,
}

pub(super) struct AitherSidebarState {
    pub active_model: String,
    pub session_id: String,
    pub busy: bool,
    pub status_line: String,
    pub available_models: Vec<String>,
    pub pillars: SixPillarsState,
    pub entries: Vec<SidebarEntry>,
}

impl AitherSidebarState {
    pub(super) fn push_entry(&mut self, role: impl Into<String>, body: impl Into<String>) {
        if self.entries.len() >= MAX_SIDEBAR_ENTRIES {
            let drain = self.entries.len() + 1 - MAX_SIDEBAR_ENTRIES;
            self.entries.drain(..drain);
        }
        self.entries.push(SidebarEntry {
            role: role.into(),
            body: body.into(),
        });
    }
}

impl Default for AitherSidebarState {
    fn default() -> Self {
        Self {
            active_model: DEFAULT_FLAGSHIP_MODEL.to_string(),
            session_id: "awcode-main".to_string(),
            busy: false,
            status_line: "awrouter :8150 · awcopilot :10001 · $0 sovereign".to_string(),
            available_models: vec![DEFAULT_FLAGSHIP_MODEL.to_string()],
            pillars: SixPillarsState::default(),
            entries: vec![SidebarEntry {
                role: "aither".to_string(),
                body: "awcode ready. Wired to awrouter (:8150), awcopilot persistent :10001/chat, and Sovereign Fusion ($0) — zero WebView overhead.".to_string(),
            }],
        }
    }
}

impl Workbench {
    pub(super) fn register_aither_commands(&mut self) {
        self.commands.register("aither.toggleSidebar", |workbench, _, _, cx| {
            let visible = workbench.is_part_visible(Part::AuxiliaryBar);
            workbench.set_part_hidden(Part::AuxiliaryBar, visible, cx);
            Outcome::done()
        });

        self.commands.register("aither.refreshModels", |workbench, _, _, cx| {
            workbench.aither_refresh_models(cx);
            Outcome::done()
        });

        self.commands.register("aither.fusionRun", |workbench, args, _, cx| {
            let task = args
                .first()
                .and_then(|v| v.as_str())
                .unwrap_or("Audit active workspace and propose minimal verified patch")
                .to_string();
            workbench.aither_run_sovereign_fusion(task, cx);
            Outcome::done()
        });

        self.commands.register("aither.chatSend", |workbench, args, _, cx| {
            let prompt = args
                .first()
                .and_then(|v| v.as_str())
                .unwrap_or("Summarize open workspace state and active awgit leases")
                .to_string();
            workbench.aither_send_chat_turn(prompt, cx);
            Outcome::done()
        });

        self.commands.register("aither.openUprize", |_, _, _, cx| {
            let url = std::env::var("UPRIZE_URL")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| DEFAULT_APP_URL.to_string());
            if is_http_url(&url) {
                cx.open_url(&url);
            }
            Outcome::done()
        });
    }

    fn aither_workspace_root(&self) -> String {
        self.folder
            .as_ref()
            .and_then(|f| f.workspace.folders.first())
            .map(|folder| folder.fs_path().display().to_string())
            .unwrap_or_else(|| ".".to_string())
    }

    fn aither_active_file(&self) -> Option<String> {
        self.active_file_to_reveal()
            .and_then(|mut paths| paths.pop())
            .map(|path| path.display().to_string())
    }

    fn aither_refresh_models(&mut self, cx: &mut Context<Self>) {
        self.aither.busy = true;
        self.aither.status_line = "Probing awrouter (/v1/models)...".to_string();
        self.notify_auxiliary_bar(cx);

        let task = cx.background_spawn(async move {
            let client = AitherClient::from_env();
            client.router.list_models()
        });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            let _ = this.update(cx, |workbench, cx| {
                workbench.aither.busy = false;
                match result {
                    Ok(models) if !models.is_empty() => {
                        let ids: Vec<String> = models.into_iter().map(|m| m.id).collect();
                        workbench.aither.status_line = format!("Router online · {} models", ids.len());
                        workbench.aither.available_models = ids;
                    }
                    Ok(_) => {
                        workbench.aither.status_line = "Router online · 0 models listed".to_string();
                    }
                    Err(err) => {
                        workbench.aither.status_line = format!("Router offline: {err}");
                    }
                }
                workbench.notify_auxiliary_bar(cx);
            });
        })
        .detach();
    }

    fn aither_run_sovereign_fusion(&mut self, task_desc: String, cx: &mut Context<Self>) {
        let root = self.aither_workspace_root();
        self.aither.busy = true;
        self.aither.status_line = "Running Sovereign Fusion ($0 local)...".to_string();
        self.aither
            .push_entry("fusion", format!("Queued preset=sovereign ($0): {task_desc}"));
        self.notify_auxiliary_bar(cx);

        let bg = cx.background_spawn(async move {
            let client = AitherClient::from_env();
            let req = FusionRequest::sovereign(task_desc, root);
            client.fusion.run(&req)
        });
        cx.spawn(async move |this, cx| {
            let result = bg.await;
            let _ = this.update(cx, |workbench, cx| {
                workbench.aither.busy = false;
                match result {
                    Ok(run) => {
                        workbench.aither.status_line =
                            format!("Fusion {} · ${:.2}", run.effective_status(), run.cost_usd);
                        workbench.aither.push_entry("ignis", run.display_summary());
                    }
                    Err(err) => {
                        workbench.aither.status_line = "Fusion endpoint offline".to_string();
                        workbench
                            .aither
                            .push_entry("error", format!("Sovereign Fusion error: {err}"));
                    }
                }
                workbench.notify_auxiliary_bar(cx);
            });
        })
        .detach();
    }

    fn aither_send_chat_turn(&mut self, message: String, cx: &mut Context<Self>) {
        let root = self.aither_workspace_root();
        let active_file = self.aither_active_file();
        let session_id = self.aither.session_id.clone();
        self.aither.busy = true;
        self.aither.status_line = "Streaming via awcopilot (/chat)...".to_string();
        self.aither.push_entry("you", message.clone());
        self.notify_auxiliary_bar(cx);

        let bg = cx.background_spawn(async move {
            let client = AitherClient::from_env();
            client.session.send_turn(&ChatTurnRequest {
                session_id,
                message,
                workspace_root: Some(root),
                active_file,
            })
        });
        cx.spawn(async move |this, cx| {
            let result = bg.await;
            let _ = this.update(cx, |workbench, cx| {
                workbench.aither.busy = false;
                match result {
                    Ok(reply) => {
                        if let Some(model) = reply.model {
                            workbench.aither.active_model = model;
                        }
                        if let Some(level) = reply.effort_level {
                            workbench.aither.pillars.effort_level = Some(level);
                        }
                        workbench.aither.status_line = "Synced with awcopilot (/chat)".to_string();
                        workbench.aither.push_entry("aither", reply.reply);
                    }
                    Err(err) => {
                        workbench.aither.status_line = "awcopilot /chat unreachable".to_string();
                        workbench
                            .aither
                            .push_entry("error", format!("awcopilot error: {err}"));
                    }
                }
                workbench.notify_auxiliary_bar(cx);
            });
        })
        .detach();
    }

    /// Native GPUI Aitherium Obsidian sidebar drawn inside `Part::AuxiliaryBar`.
    pub(super) fn render_aither_sidebar(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let effort = self
            .aither
            .pillars
            .effort_level
            .map(|l| format!("L{l}"))
            .unwrap_or_else(|| "AUTO".to_string());
        let active_model = self.aither.active_model.clone();
        let status = self.aither.status_line.clone();
        let start = self
            .aither
            .entries
            .len()
            .saturating_sub(VISIBLE_SIDEBAR_ENTRIES);

        let pillars = [
            PillarKind::P1Intent,
            PillarKind::P2Context,
            PillarKind::P3MctsPlan,
            PillarKind::P4Orchestration,
            PillarKind::P5Creation,
            PillarKind::P6Crystallization,
        ];

        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .bg(rgb(OBSIDIAN_BG))
            .text_color(rgb(TEXT_PRIMARY))
            .p(px(10.))
            .gap(px(8.))
            // Header card
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.))
                    .p(px(10.))
                    .rounded(px(8.))
                    .bg(rgb(OBSIDIAN_CARD))
                    .border_1()
                    .border_color(rgba(0xFFFFFF18))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .text_color(rgb(EMERALD))
                                    .child("AWCODE · SOVEREIGN $0"),
                            )
                            .child(
                                div()
                                    .text_size(px(10.))
                                    .text_color(rgb(CYAN))
                                    .child(format!("{active_model} · {effort}")),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(rgb(TEXT_MUTED))
                            .child(status),
                    ),
            )
            // Six Pillars telemetry strip
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(px(4.))
                    .children(pillars.into_iter().map(|pillar| {
                        let active = self.aither.pillars.events.iter().any(|e| e.pillar == pillar);
                        div()
                            .px(px(6.))
                            .py(px(2.))
                            .rounded(px(4.))
                            .bg(rgb(OBSIDIAN_CARD))
                            .border_1()
                            .border_color(if active { rgba(0x10B98188) } else { rgba(0xFFFFFF14) })
                            .text_size(px(10.))
                            .text_color(if active { rgb(EMERALD) } else { rgb(TEXT_MUTED) })
                            .child(pillar.short_label())
                    })),
            )
            // Native action buttons routed through `Commands`
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(px(6.))
                    .child(
                        div()
                            .id("aither-btn-fusion")
                            .px(px(8.))
                            .py(px(4.))
                            .rounded(px(6.))
                            .bg(rgb(OBSIDIAN_CARD))
                            .border_1()
                            .border_color(rgba(0x10B98166))
                            .text_size(px(11.))
                            .text_color(rgb(EMERALD))
                            .cursor_pointer()
                            .on_click(cx.listener(|workbench, _, window, cx| {
                                let _ = workbench.execute_command("aither.fusionRun", Vec::new(), window, cx);
                            }))
                            .child("Fusion Run ($0)"),
                    )
                    .child(
                        div()
                            .id("aither-btn-models")
                            .px(px(8.))
                            .py(px(4.))
                            .rounded(px(6.))
                            .bg(rgb(OBSIDIAN_CARD))
                            .border_1()
                            .border_color(rgba(0xFFFFFF18))
                            .text_size(px(11.))
                            .text_color(rgb(TEXT_PRIMARY))
                            .cursor_pointer()
                            .on_click(cx.listener(|workbench, _, window, cx| {
                                let _ = workbench.execute_command("aither.refreshModels", Vec::new(), window, cx);
                            }))
                            .child("awrouter :8150"),
                    )
                    .child(
                        div()
                            .id("aither-btn-uprize")
                            .px(px(8.))
                            .py(px(4.))
                            .rounded(px(6.))
                            .bg(rgb(OBSIDIAN_CARD))
                            .border_1()
                            .border_color(rgba(0x00E5FF44))
                            .text_size(px(11.))
                            .text_color(rgb(CYAN))
                            .cursor_pointer()
                            .on_click(cx.listener(|workbench, _, window, cx| {
                                let _ = workbench.execute_command("aither.openUprize", Vec::new(), window, cx);
                            }))
                            .child("UprizeOS"),
                    ),
            )
            // Chronological timeline feed (bounded slice, zero full-Vec clone per frame)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .gap(px(6.))
                    .children(self.aither.entries[start..].iter().map(|entry| {
                        div()
                            .p(px(8.))
                            .rounded(px(6.))
                            .bg(rgb(OBSIDIAN_CARD))
                            .border_1()
                            .border_color(rgba(0xFFFFFF12))
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .child(
                                div()
                                    .text_size(px(10.))
                                    .text_color(rgb(CYAN))
                                    .child(entry.role.to_ascii_uppercase()),
                            )
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgb(TEXT_PRIMARY))
                                    .child(entry.body.clone()),
                            )
                    })),
            )
            .into_any_element()
    }
}
