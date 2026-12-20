"""Light/Dark theme styling and persistent UI preference bridge to shared UserSettings."""
from __future__ import annotations
import tkinter as tk
from tkinter import font as tkfont, ttk
from typing import Any, Dict, Optional
from lapo.config import (
    LEGACY_UI_PREFS_FILE,
    UserSettings,
    load_user_settings,
    save_user_settings,
)
# Kept exported for backward compatibility with older callers/tests.
PREFS_FILE = LEGACY_UI_PREFS_FILE
DARK_THEME: Dict[str, str] = {
    "name": "dark",
    "bg": "#0e141b",
    "panel_bg": "#141d26",
    "card_bg": "#18232e",
    "fg": "#e6edf3",
    "muted_fg": "#8b9eb0",
    "accent": "#2f81f7",
    "accent_hover": "#388bfd",
    "success": "#2ea043",
    "warning": "#d29922",
    "danger": "#f85149",
    "border": "#2a394a",
    "frame_border": "#8f7e49",
    "entry_bg": "#0b1117",
    "entry_fg": "#e6edf3",
    "text_bg": "#0b1016",
    "text_fg": "#d2deea",
    "row_even": "#0b1016",
    "row_odd": "#131c26",
    "thinking_fg": "#e3b341",
    "output_fg": "#79c0ff",
    "select_bg": "#264f78",
    "select_fg": "#ffffff",
    "tab_bg": "#131c25",
    "tab_active_bg": "#233242",
}
LIGHT_THEME: Dict[str, str] = {
    "name": "light",
    "bg": "#f3f5f8",
    "panel_bg": "#ffffff",
    "card_bg": "#eef2f6",
    "fg": "#1c2430",
    "muted_fg": "#576574",
    "accent": "#0969da",
    "accent_hover": "#0550ae",
    "success": "#1a7f37",
    "warning": "#9a6700",
    "danger": "#cf222e",
    "border": "#d0d7de",
    "frame_border": "#c5ced8",
    "entry_bg": "#ffffff",
    "entry_fg": "#1c2430",
    "text_bg": "#ffffff",
    "text_fg": "#1c2430",
    "row_even": "#ffffff",
    "row_odd": "#f1f5f9",
    "thinking_fg": "#7a4f01",
    "output_fg": "#0550ae",
    "select_bg": "#b6d4fe",
    "select_fg": "#0b1f3a",
    "tab_bg": "#e6ebf1",
    "tab_active_bg": "#ffffff",
}
def load_ui_prefs() -> Dict[str, Any]:
    """Load user-wide preferences from the shared UserSettings store (auto-migrating legacy prefs)."""
    data = load_user_settings().to_safe_dict()
    data["last_primary_proxy"] = data.get("last_primary_proxy") or ""
    data["last_fallback_proxy"] = data.get("last_fallback_proxy") or ""
    return data
def save_ui_prefs(prefs: Dict[str, Any]) -> None:
    """Persist user-wide preferences via the shared UserSettings store (never persists secrets)."""
    try:
        settings = UserSettings.from_dict(prefs)
        save_user_settings(settings)
    except Exception:
        pass
class ThemeManager:
    """Applies cohesive Light or Dark palettes across ttk and classic tk widgets."""
    def __init__(
        self,
        root: tk.Tk,
        initial_theme: str = "dark",
        *,
        ui_font_size: int = 10,
        dark_gold_borders: bool = True,
    ) -> None:
        self.root = root
        self.style = ttk.Style(root)
        try:
            self.style.theme_use("clam")
        except tk.TclError:
            pass
        self.ui_font_size: int = max(8, min(16, int(ui_font_size)))
        self.dark_gold_borders: bool = bool(dark_gold_borders)
        self.current: Dict[str, str] = DARK_THEME if initial_theme != "light" else LIGHT_THEME
        self._registered_treeviews: list[Any] = []
    def register_treeview(self, enhancer: Any) -> None:
        if enhancer not in self._registered_treeviews:
            self._registered_treeviews.append(enhancer)
    def apply(
        self,
        theme_name: str,
        *,
        ui_font_size: Optional[int] = None,
        dark_gold_borders: Optional[bool] = None,
    ) -> Dict[str, str]:
        if ui_font_size is not None:
            self.ui_font_size = max(8, min(16, int(ui_font_size)))
        if dark_gold_borders is not None:
            self.dark_gold_borders = bool(dark_gold_borders)
        base_palette = LIGHT_THEME if theme_name == "light" else DARK_THEME
        palette = dict(base_palette)
        active_border = (
            palette["frame_border"]
            if (palette["name"] == "dark" and self.dark_gold_borders)
            else palette["border"]
        )
        palette["active_frame_border"] = active_border
        self.current = palette
        s = self.style
        pt = self.ui_font_size
        title_pt = min(20, pt + 3)
        badge_pt = max(8, pt - 1)
        row_h = max(24, int(round(pt * 2.55)))
        for font_name in ("TkDefaultFont", "TkTextFont", "TkMenuFont", "TkHeadingFont"):
            try:
                tkfont.nametofont(font_name).configure(family="Segoe UI", size=pt)
            except Exception:
                pass
        self.root.configure(bg=palette["bg"])
        self.root.option_add("*TCombobox*Listbox.background", palette["entry_bg"])
        self.root.option_add("*TCombobox*Listbox.foreground", palette["entry_fg"])
        self.root.option_add("*TCombobox*Listbox.selectBackground", palette["select_bg"])
        self.root.option_add("*TCombobox*Listbox.selectForeground", palette["select_fg"])
        self.root.option_add("*TCombobox*Listbox.font", ("Segoe UI", pt))
        s.configure(".", background=palette["bg"], foreground=palette["fg"], font=("Segoe UI", pt))
        s.configure("TFrame", background=palette["bg"])
        s.configure("Panel.TFrame", background=palette["panel_bg"])
        s.configure("Card.TFrame", background=palette["card_bg"])
        s.configure("TSeparator", background=active_border)
        s.configure(
            "TLabelframe",
            background=palette["panel_bg"],
            foreground=palette["accent"],
            bordercolor=active_border,
            lightcolor=active_border,
            darkcolor=active_border,
        )
        s.configure(
            "TLabelframe.Label",
            background=palette["panel_bg"],
            foreground=palette["accent"],
            font=("Segoe UI", pt, "bold"),
        )
        # Labels & semantic status badges
        s.configure("TLabel", background=palette["panel_bg"], foreground=palette["fg"])
        s.configure("Bg.TLabel", background=palette["bg"], foreground=palette["fg"])
        s.configure("BgMuted.TLabel", background=palette["bg"], foreground=palette["muted_fg"])
        s.configure("Muted.TLabel", background=palette["panel_bg"], foreground=palette["muted_fg"])
        s.configure("Card.TLabel", background=palette["card_bg"], foreground=palette["fg"])
        s.configure("CardMuted.TLabel", background=palette["card_bg"], foreground=palette["muted_fg"])
        s.configure("Section.TLabel", background=palette["panel_bg"], foreground=palette["accent"], font=("Segoe UI", pt, "bold"))
        s.configure("Title.TLabel", background=palette["bg"], foreground=palette["fg"], font=("Segoe UI", title_pt, "bold"))
        s.configure("Success.TLabel", background=palette["panel_bg"], foreground=palette["success"], font=("Segoe UI", pt, "bold"))
        s.configure("Warning.TLabel", background=palette["panel_bg"], foreground=palette["warning"], font=("Segoe UI", pt, "bold"))
        s.configure("Danger.TLabel", background=palette["panel_bg"], foreground=palette["danger"], font=("Segoe UI", pt, "bold"))
        s.configure("Badge.TLabel", background=palette["card_bg"], foreground=palette["fg"], padding=(6, 2), font=("Segoe UI", badge_pt, "bold"))
        s.configure("WarnBadge.TLabel", background=palette["card_bg"], foreground=palette["warning"], padding=(6, 2), font=("Segoe UI", badge_pt, "bold"))
        s.configure("DangerBadge.TLabel", background=palette["card_bg"], foreground=palette["danger"], padding=(6, 2), font=("Segoe UI", badge_pt, "bold"))
        # Text inputs, comboboxes & spinboxes
        s.configure(
            "TEntry",
            fieldbackground=palette["entry_bg"],
            foreground=palette["entry_fg"],
            insertcolor=palette["fg"],
            bordercolor=active_border,
        )
        s.map(
            "TEntry",
            fieldbackground=[("disabled", palette["card_bg"])],
            foreground=[("disabled", palette["muted_fg"])],
        )
        s.configure(
            "TSpinbox",
            fieldbackground=palette["entry_bg"],
            background=palette["card_bg"],
            foreground=palette["entry_fg"],
            arrowcolor=palette["fg"],
            bordercolor=active_border,
            insertcolor=palette["fg"],
        )
        s.map(
            "TSpinbox",
            fieldbackground=[("disabled", palette["card_bg"])],
            foreground=[("disabled", palette["muted_fg"])],
        )
        s.configure(
            "TCombobox",
            fieldbackground=palette["entry_bg"],
            background=palette["card_bg"],
            foreground=palette["entry_fg"],
            arrowcolor=palette["fg"],
            bordercolor=active_border,
        )
        s.map(
            "TCombobox",
            fieldbackground=[("readonly", palette["entry_bg"]), ("disabled", palette["card_bg"])],
            foreground=[("readonly", palette["entry_fg"]), ("disabled", palette["muted_fg"])],
        )
        # Checkbuttons & Radiobuttons
        for style_name, bg_key in (
            ("TCheckbutton", "panel_bg"),
            ("Card.TCheckbutton", "card_bg"),
            ("Bg.TCheckbutton", "bg"),
            ("TRadiobutton", "panel_bg"),
            ("Card.TRadiobutton", "card_bg"),
            ("Bg.TRadiobutton", "bg"),
        ):
            s.configure(
                style_name,
                background=palette[bg_key],
                foreground=palette["fg"],
                indicatorbackground=palette["entry_bg"],
                indicatorforeground="#ffffff",
                focuscolor=palette["accent"],
            )
            s.map(
                style_name,
                background=[("active", palette[bg_key])],
                foreground=[("disabled", palette["muted_fg"])],
                indicatorbackground=[
                    ("selected", palette["accent"]),
                    ("active", palette["tab_active_bg"]),
                    ("disabled", palette["card_bg"]),
                ],
            )
        # Buttons
        s.configure(
            "TButton",
            background=palette["card_bg"],
            foreground=palette["fg"],
            bordercolor=active_border,
            padding=(8, 4),
            font=("Segoe UI", pt),
        )
        s.map(
            "TButton",
            background=[("active", palette["tab_active_bg"]), ("disabled", palette["bg"])],
            foreground=[("disabled", palette["muted_fg"])],
        )
        s.configure(
            "Accent.TButton",
            background=palette["accent"],
            foreground="#ffffff",
            font=("Segoe UI", pt, "bold"),
            padding=(10, 5),
        )
        s.map(
            "Accent.TButton",
            background=[("active", palette["accent_hover"]), ("disabled", palette["border"])],
        )
        s.configure(
            "Success.TButton",
            background=palette["success"],
            foreground="#ffffff",
            font=("Segoe UI", pt, "bold"),
            padding=(12, 6),
        )
        s.map("Success.TButton", background=[("disabled", palette["border"])])
        s.configure(
            "Warning.TButton",
            background=palette["warning"],
            foreground="#0e141b",
            font=("Segoe UI", pt, "bold"),
            padding=(10, 5),
        )
        s.map("Warning.TButton", background=[("disabled", palette["border"])])
        s.configure(
            "Danger.TButton",
            background=palette["danger"],
            foreground="#ffffff",
            font=("Segoe UI", pt, "bold"),
            padding=(10, 5),
        )
        s.map("Danger.TButton", background=[("disabled", palette["border"])])
        # Notebooks, Treeviews, Progressbar & PanedWindow
        s.configure("TNotebook", background=palette["panel_bg"], bordercolor=active_border)
        s.configure(
            "TNotebook.Tab",
            background=palette["tab_bg"],
            foreground=palette["muted_fg"],
            bordercolor=active_border,
            padding=(10, 5),
            font=("Segoe UI", pt),
        )
        s.map(
            "TNotebook.Tab",
            background=[("selected", palette["tab_active_bg"])],
            foreground=[("selected", palette["fg"])],
        )
        s.configure(
            "Treeview",
            background=palette["text_bg"],
            fieldbackground=palette["text_bg"],
            foreground=palette["text_fg"],
            bordercolor=active_border,
            rowheight=row_h,
            font=("Segoe UI", pt),
        )
        s.configure(
            "Treeview.Heading",
            background=palette["card_bg"],
            foreground=palette["fg"],
            bordercolor=active_border,
            relief="raised",
            font=("Segoe UI", pt, "bold"),
        )
        s.map(
            "Treeview",
            background=[("selected", palette["select_bg"])],
            foreground=[("selected", palette["select_fg"])],
        )
        for enhancer in list(self._registered_treeviews):
            try:
                if enhancer.tree.winfo_exists():
                    enhancer.apply_theme_colors()
                else:
                    self._registered_treeviews.remove(enhancer)
            except Exception:
                pass
        s.configure(
            "Horizontal.TProgressbar",
            troughcolor=palette["entry_bg"],
            background=palette["accent"],
            bordercolor=palette["border"],
        )
        s.configure("TPanedwindow", background=palette["border"])
        return palette
    def style_text_widget(self, widget: tk.Text, fg_key: str = "text_fg") -> None:
        p = self.current
        widget.configure(
            bg=p["text_bg"],
            fg=p.get(fg_key, p["text_fg"]),
            insertbackground=p["fg"],
            selectbackground=p["select_bg"],
            selectforeground=p["select_fg"],
            highlightbackground=p["border"],
            highlightcolor=p["accent"],
            highlightthickness=1,
            relief="flat",
        )
    def style_toplevel(self, window: tk.Toplevel) -> None:
        window.configure(bg=self.current["bg"])