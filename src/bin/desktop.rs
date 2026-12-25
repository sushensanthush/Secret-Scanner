use eframe::egui;
use secret_scanner_rs::{count_severity, json_report, scan_path, text_report, Finding, Severity};
use std::fs;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::Duration;

const BACKGROUND: egui::Color32 = egui::Color32::from_rgb(5, 5, 5);
const PANEL: egui::Color32 = egui::Color32::from_rgb(18, 18, 18);
const PANEL_LIGHT: egui::Color32 = egui::Color32::from_rgb(28, 28, 28);
const BORDER: egui::Color32 = egui::Color32::from_rgb(44, 44, 44);
const TEXT: egui::Color32 = egui::Color32::from_rgb(255, 255, 255);
const MUTED: egui::Color32 = egui::Color32::from_rgb(163, 163, 163);
const ACCENT: egui::Color32 = egui::Color32::from_rgb(255, 255, 255);
const ACCENT_DARK: egui::Color32 = egui::Color32::from_rgb(38, 38, 38);
const HIGH: egui::Color32 = egui::Color32::from_rgb(255, 69, 58);
const MEDIUM: egui::Color32 = egui::Color32::from_rgb(255, 214, 10);
const LOW: egui::Color32 = egui::Color32::from_rgb(10, 132, 255);
const SUCCESS: egui::Color32 = egui::Color32::from_rgb(48, 209, 88);

#[derive(Clone, Copy, PartialEq, Eq)]
enum SeverityFilter {
    All,
    High,
    Medium,
    Low,
}

impl SeverityFilter {
    fn label(self) -> &'static str {
        match self {
            SeverityFilter::All => "All",
            SeverityFilter::High => "High",
            SeverityFilter::Medium => "Medium",
            SeverityFilter::Low => "Low",
        }
    }

    fn matches(self, severity: Severity) -> bool {
        match self {
            SeverityFilter::All => true,
            SeverityFilter::High => severity == Severity::High,
            SeverityFilter::Medium => severity == Severity::Medium,
            SeverityFilter::Low => severity == Severity::Low,
        }
    }
}

struct ScanResult {
    findings: Vec<Finding>,
    files_scanned: usize,
}

struct SecretScannerApp {
    path: String,
    findings: Vec<Finding>,
    files_scanned: Option<usize>,
    filter: SeverityFilter,
    status: String,
    scan_receiver: Option<Receiver<ScanResult>>,
}

impl Default for SecretScannerApp {
    fn default() -> Self {
        Self {
            path: ".".to_string(),
            findings: Vec::new(),
            files_scanned: None,
            filter: SeverityFilter::All,
            status: "Choose a file or folder, then run a scan.".to_string(),
            scan_receiver: None,
        }
    }
}

impl SecretScannerApp {
    fn new(context: &eframe::CreationContext<'_>) -> Self {
        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = BACKGROUND;
        visuals.window_fill = PANEL;
        visuals.extreme_bg_color = BACKGROUND;
        visuals.faint_bg_color = PANEL_LIGHT;
        visuals.widgets.noninteractive.bg_fill = PANEL;
        visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, BORDER);
        visuals.widgets.noninteractive.corner_radius = egui::CornerRadius::same(14);
        visuals.widgets.inactive.bg_fill = PANEL_LIGHT;
        visuals.widgets.inactive.bg_stroke = egui::Stroke::NONE;
        visuals.widgets.inactive.corner_radius = egui::CornerRadius::same(14);
        visuals.widgets.inactive.fg_stroke = egui::Stroke::new(1.0, TEXT);
        visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(42, 42, 42);
        visuals.widgets.hovered.bg_stroke = egui::Stroke::NONE;
        visuals.widgets.hovered.corner_radius = egui::CornerRadius::same(14);
        visuals.widgets.hovered.fg_stroke = egui::Stroke::new(1.0, TEXT);
        visuals.widgets.active.bg_fill = egui::Color32::from_rgb(58, 58, 58);
        visuals.widgets.active.bg_stroke = egui::Stroke::NONE;
        visuals.widgets.active.corner_radius = egui::CornerRadius::same(14);
        visuals.selection.bg_fill = TEXT;
        visuals.selection.stroke = egui::Stroke::new(1.0, TEXT);
        context.egui_ctx.set_visuals(visuals);

        Self::default()
    }

    fn is_scanning(&self) -> bool {
        self.scan_receiver.is_some()
    }

    fn start_scan(&mut self) {
        let path_text = self.path.trim().to_string();
        if path_text.is_empty() {
            self.status = "Enter a file or folder path first.".to_string();
            return;
        }

        let path = PathBuf::from(&path_text);
        if !path.exists() {
            self.status = format!("Path does not exist: {}", path_text);
            return;
        }

        let (sender, receiver) = mpsc::channel();
        self.scan_receiver = Some(receiver);
        self.status = format!("Scanning {} ...", path_text);

        thread::spawn(move || {
            let mut findings = Vec::new();
            let mut files_scanned = 0;
            scan_path(&path, &mut findings, &mut files_scanned);

            let _ = sender.send(ScanResult {
                findings,
                files_scanned,
            });
        });
    }

    fn poll_scan(&mut self, ui: &egui::Ui) {
        let Some(receiver) = &self.scan_receiver else {
            return;
        };

        match receiver.try_recv() {
            Ok(result) => {
                self.files_scanned = Some(result.files_scanned);
                self.findings = result.findings;
                self.scan_receiver = None;

                if self.findings.is_empty() {
                    self.status = "Scan complete. No potential secrets found.".to_string();
                } else {
                    self.status = format!(
                        "Scan complete. {} potential secret(s) found.",
                        self.findings.len()
                    );
                }
            }
            Err(TryRecvError::Empty) => {
                ui.ctx().request_repaint_after(Duration::from_millis(100));
            }
            Err(TryRecvError::Disconnected) => {
                self.scan_receiver = None;
                self.status = "Scan stopped before it finished. Please try again.".to_string();
            }
        }
    }

    fn choose_folder(&mut self) {
        if let Some(folder) = rfd::FileDialog::new()
            .set_title("Choose a folder to scan")
            .pick_folder()
        {
            self.path = folder.display().to_string();
            self.status = "Folder selected. Run the scan when you are ready.".to_string();
        }
    }

    fn choose_file(&mut self) {
        if let Some(file) = rfd::FileDialog::new()
            .set_title("Choose a file to scan")
            .pick_file()
        {
            self.path = file.display().to_string();
            self.status = "File selected. Run the scan when you are ready.".to_string();
        }
    }

    fn clear_results(&mut self) {
        self.findings.clear();
        self.files_scanned = None;
        self.filter = SeverityFilter::All;
        self.status = "Results cleared.".to_string();
    }

    fn export_report(&mut self, json: bool) {
        let Some(files_scanned) = self.files_scanned else {
            self.status = "Run a scan before exporting a report.".to_string();
            return;
        };

        let (file_name, filter_name, extension, report) = if json {
            (
                "secret-scan-report.json",
                "JSON report",
                "json",
                json_report(&self.findings, files_scanned),
            )
        } else {
            (
                "secret-scan-report.txt",
                "Text report",
                "txt",
                text_report(&self.findings, files_scanned),
            )
        };

        let Some(output_path) = rfd::FileDialog::new()
            .set_title("Save scan report")
            .set_file_name(file_name)
            .add_filter(filter_name, &[extension])
            .save_file()
        else {
            return;
        };

        match fs::write(&output_path, report) {
            Ok(()) => {
                self.status = format!("Report saved to {}", output_path.display());
            }
            Err(error) => {
                self.status = format!("Could not save report: {}", error);
            }
        }
    }

    fn visible_findings(&self) -> Vec<Finding> {
        self.findings
            .iter()
            .filter(|finding| self.filter.matches(finding.severity))
            .cloned()
            .collect()
    }
}

fn card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(PANEL)
        .stroke(egui::Stroke::new(1.0, BORDER))
        .corner_radius(egui::CornerRadius::same(20))
        .inner_margin(egui::Margin::same(16))
}

fn summary_card(
    ui: &mut egui::Ui,
    label: &str,
    value: usize,
    note: &str,
    color: egui::Color32,
) {
    card_frame().show(ui, |ui| {
        ui.set_min_height(62.0);
        ui.label(
            egui::RichText::new(label)
                .size(12.0)
                .strong()
                .color(MUTED),
        );
        ui.add_space(8.0);
        ui.label(
            egui::RichText::new(value.to_string())
                .size(28.0)
                .strong()
                .color(color),
        );
        ui.add_space(4.0);
        ui.label(egui::RichText::new(note).size(12.0).color(MUTED));
    });
}

fn severity_color(severity: Severity) -> egui::Color32 {
    match severity {
        Severity::High => HIGH,
        Severity::Medium => MEDIUM,
        Severity::Low => LOW,
    }
}

fn severity_pill(ui: &mut egui::Ui, severity: Severity) {
    let color = severity_color(severity);
    let fill = egui::Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 26);
    egui::Frame::new()
        .fill(fill)
        .stroke(egui::Stroke::new(1.0, color))
        .corner_radius(egui::CornerRadius::same(20))
        .inner_margin(egui::Margin::symmetric(11, 4))
        .show(ui, |ui| {
            ui.label(
                egui::RichText::new(severity.label())
                    .size(11.0)
                    .strong()
                    .color(color),
            );
        });
}

impl eframe::App for SecretScannerApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll_scan(ui);

        let panel_frame = egui::Frame::new()
            .fill(BACKGROUND)
            .inner_margin(egui::Margin::symmetric(28, 24));

        egui::CentralPanel::default()
            .frame(panel_frame)
            .show(ui, |ui| {
                let content_width = ui.available_width().min(1120.0);
                let side_space = ((ui.available_width() - content_width) / 2.0).max(0.0);

                ui.horizontal(|ui| {
                    if side_space > 0.0 {
                        ui.add_space(side_space);
                    }

                    ui.allocate_ui_with_layout(
                        egui::vec2(content_width, ui.available_height()),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.set_width(content_width);
                            ui.spacing_mut().item_spacing = egui::vec2(12.0, 10.0);

                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.label(
                                        egui::RichText::new("Secret Scanner")
                                            .size(34.0)
                                            .strong()
                                            .color(TEXT),
                                    );
                                    ui.label(
                                        egui::RichText::new(
                                            "Find potential hardcoded secrets before they reach GitHub.",
                                        )
                                        .size(15.0)
                                        .color(MUTED),
                                    );
                                });

                            });

                            ui.add_space(14.0);

                            card_frame().show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.label(
                                        egui::RichText::new("Scan target")
                                            .size(16.0)
                                            .strong()
                                            .color(TEXT),
                                    );
                                    ui.label(
                                        egui::RichText::new("Secret values are never shown.")
                                            .size(13.0)
                                            .color(MUTED),
                                    );
                                });

                                ui.add_space(12.0);
                                ui.add_sized(
                                    [ui.available_width(), 42.0],
                                    egui::TextEdit::singleline(&mut self.path)
                                        .hint_text("Enter a file or folder path"),
                                );

                                ui.add_space(12.0);
                                ui.horizontal(|ui| {
                                    if ui
                                        .add_sized(
                                            [150.0, 40.0],
                                            egui::Button::new("Choose Folder"),
                                        )
                                        .clicked()
                                    {
                                        self.choose_folder();
                                    }

                                    if ui
                                        .add_sized(
                                            [132.0, 40.0],
                                            egui::Button::new("Choose File"),
                                        )
                                        .clicked()
                                    {
                                        self.choose_file();
                                    }

                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            let scan_button = egui::Button::new(
                                                egui::RichText::new(if self.is_scanning() {
                                                    "Scanning"
                                                } else {
                                                    "Scan Now"
                                                })
                                                .size(15.0)
                                                .strong()
                                                .color(BACKGROUND),
                                            )
                                            .fill(ACCENT)
                                            .corner_radius(egui::CornerRadius::same(14));

                                            if ui
                                                .add_enabled(
                                                    !self.is_scanning(),
                                                    egui::Button::new("Clear")
                                                        .min_size(egui::vec2(96.0, 40.0)),
                                                )
                                                .clicked()
                                            {
                                                self.clear_results();
                                            }

                                            if ui
                                                .add_enabled(
                                                    !self.is_scanning(),
                                                    scan_button.min_size(egui::vec2(150.0, 40.0)),
                                                )
                                                .clicked()
                                            {
                                                self.start_scan();
                                            }
                                        },
                                    );
                                });

                                ui.add_space(12.0);
                                ui.horizontal(|ui| {
                                    if self.is_scanning() {
                                        ui.spinner();
                                    }
                                    ui.label(
                                        egui::RichText::new(&self.status)
                                            .size(14.0)
                                            .color(MUTED),
                                    );
                                });
                            });

                            ui.add_space(12.0);

                            let files_scanned = self.files_scanned.unwrap_or(0);
                            let high = count_severity(&self.findings, Severity::High);
                            let medium = count_severity(&self.findings, Severity::Medium);
                            let low = count_severity(&self.findings, Severity::Low);

                            ui.columns(5, |columns| {
                                summary_card(
                                    &mut columns[0],
                                    "FILES SCANNED",
                                    files_scanned,
                                    "Files checked",
                                    TEXT,
                                );
                                summary_card(
                                    &mut columns[1],
                                    "TOTAL FINDINGS",
                                    self.findings.len(),
                                    "Potential secrets",
                                    if self.files_scanned.is_some() && self.findings.is_empty() {
                                        SUCCESS
                                    } else {
                                        TEXT
                                    },
                                );
                                summary_card(
                                    &mut columns[2],
                                    "HIGH",
                                    high,
                                    "Fix first",
                                    HIGH,
                                );
                                summary_card(
                                    &mut columns[3],
                                    "MEDIUM",
                                    medium,
                                    "Review next",
                                    MEDIUM,
                                );
                                summary_card(
                                    &mut columns[4],
                                    "LOW",
                                    low,
                                    "Lower risk",
                                    LOW,
                                );
                            });

                            ui.add_space(12.0);

                            let visible_findings = self.visible_findings();
                            let findings_height = (ui.available_height() - 44.0).max(240.0);

                            card_frame().show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.set_min_height(findings_height);

                                ui.horizontal_wrapped(|ui| {
                                    ui.vertical(|ui| {
                                        ui.label(
                                            egui::RichText::new("Findings")
                                                .size(20.0)
                                                .strong()
                                                .color(TEXT),
                                        );
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "{} shown",
                                                visible_findings.len()
                                            ))
                                            .size(13.0)
                                            .color(MUTED),
                                        );
                                    });

                                    ui.add_space(24.0);
                                    ui.label(
                                        egui::RichText::new("Severity")
                                            .size(13.0)
                                            .strong()
                                            .color(MUTED),
                                    );

                                    egui::Frame::new()
                                        .fill(BACKGROUND)
                                        .stroke(egui::Stroke::new(1.0, BORDER))
                                        .corner_radius(egui::CornerRadius::same(14))
                                        .inner_margin(egui::Margin::same(4))
                                        .show(ui, |ui| {
                                            ui.horizontal(|ui| {
                                                ui.spacing_mut().item_spacing.x = 4.0;
                                                for filter in [
                                                    SeverityFilter::All,
                                                    SeverityFilter::High,
                                                    SeverityFilter::Medium,
                                                    SeverityFilter::Low,
                                                ] {
                                                    let selected = self.filter == filter;
                                                    let button = egui::Button::new(
                                                        egui::RichText::new(filter.label())
                                                            .size(13.0)
                                                            .strong()
                                                            .color(if selected {
                                                                BACKGROUND
                                                            } else {
                                                                MUTED
                                                            }),
                                                    )
                                                    .fill(if selected {
                                                        TEXT
                                                    } else {
                                                        egui::Color32::TRANSPARENT
                                                    })
                                                    .stroke(egui::Stroke::NONE)
                                                    .corner_radius(
                                                        egui::CornerRadius::same(10),
                                                    );
                                                    if ui
                                                        .add_sized([72.0, 34.0], button)
                                                        .clicked()
                                                    {
                                                        self.filter = filter;
                                                    }
                                                }
                                            });
                                        });

                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            let can_export = self.files_scanned.is_some()
                                                && !self.is_scanning();

                                            if ui
                                                .add_enabled(
                                                    can_export,
                                                    egui::Button::new("Export Text")
                                                        .min_size(egui::vec2(116.0, 38.0)),
                                                )
                                                .clicked()
                                            {
                                                self.export_report(false);
                                            }

                                            if ui
                                                .add_enabled(
                                                    can_export,
                                                    egui::Button::new("Export JSON")
                                                        .min_size(egui::vec2(116.0, 38.0)),
                                                )
                                                .clicked()
                                            {
                                                self.export_report(true);
                                            }
                                        },
                                    );
                                });

                                ui.add_space(14.0);
                                ui.separator();
                                ui.add_space(10.0);

                                if self.is_scanning() {
                                    ui.horizontal(|ui| {
                                        ui.spinner();
                                        ui.label(
                                            egui::RichText::new(
                                                "Scanning files. Secret values stay hidden.",
                                            )
                                            .color(MUTED),
                                        );
                                    });
                                } else if self.files_scanned.is_none() {
                                    ui.vertical_centered(|ui| {
                                        ui.add_space(54.0);
                                        ui.label(
                                            egui::RichText::new("No scan yet")
                                                .size(20.0)
                                                .strong()
                                                .color(TEXT),
                                        );
                                        ui.label(
                                            egui::RichText::new(
                                                "Choose a project folder and press Scan Now.",
                                            )
                                            .size(14.0)
                                            .color(MUTED),
                                        );
                                    });
                                } else if visible_findings.is_empty() {
                                    ui.vertical_centered(|ui| {
                                        ui.add_space(54.0);
                                        let title = if self.findings.is_empty() {
                                            "No potential secrets found"
                                        } else {
                                            "No findings in this filter"
                                        };
                                        ui.label(
                                            egui::RichText::new(title)
                                                .size(20.0)
                                                .strong()
                                                .color(if self.findings.is_empty() {
                                                    SUCCESS
                                                } else {
                                                    TEXT
                                                }),
                                        );
                                        ui.label(
                                            egui::RichText::new(
                                                "The report still contains file counts and severity totals.",
                                            )
                                            .size(14.0)
                                            .color(MUTED),
                                        );
                                    });
                                } else {
                                    egui::ScrollArea::vertical()
                                        .auto_shrink([false, false])
                                        .max_height((findings_height - 126.0).max(120.0))
                                        .show(ui, |ui| {
                                            egui::Grid::new("findings_grid")
                                                .striped(true)
                                                .spacing([20.0, 8.0])
                                                .min_col_width(92.0)
                                                .show(ui, |ui| {
                                                    for heading in
                                                        ["Severity", "File", "Line", "Type"]
                                                    {
                                                        ui.label(
                                                            egui::RichText::new(heading)
                                                                .size(12.0)
                                                                .strong()
                                                                .color(MUTED),
                                                        );
                                                    }
                                                    ui.end_row();

                                                    for finding in visible_findings {
                                                        severity_pill(ui, finding.severity);
                                                        ui.label(
                                                            egui::RichText::new(&finding.file)
                                                                .size(13.0)
                                                                .monospace()
                                                                .color(TEXT),
                                                        );
                                                        ui.label(
                                                            egui::RichText::new(
                                                                finding.line.to_string(),
                                                            )
                                                            .size(13.0)
                                                            .color(TEXT),
                                                        );
                                                        ui.label(
                                                            egui::RichText::new(
                                                                finding.secret_type,
                                                            )
                                                            .size(13.0)
                                                            .color(TEXT),
                                                        );
                                                        ui.end_row();
                                                    }
                                                });
                                        });
                                }
                            });

                            ui.add_space(12.0);
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new(
                                        "Privacy: scanning stays on this computer. Reports contain file, line, type, and severity only.",
                                    )
                                    .size(12.0)
                                    .color(MUTED),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.label(
                                            egui::RichText::new("Secret Scanner 0.1.0")
                                                .size(12.0)
                                                .color(MUTED),
                                        );
                                    },
                                );
                            });
                        },
                    );
                });
            });
    }
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Secret Scanner")
            .with_inner_size([1180.0, 800.0])
            .with_min_inner_size([920.0, 640.0]),
        ..Default::default()
    };

    eframe::run_native(
        "Secret Scanner",
        options,
        Box::new(|context| Ok(Box::new(SecretScannerApp::new(context)))),
    )
}

