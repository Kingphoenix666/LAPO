"""
Shared ttk.Treeview & Nested Scroll ergonomics for LAPO:
- Empty-space click deselection
- Horizontal & vertical scrollbars with full-content column auto-fit (every column opens wide
  enough for its header & longest row text at the active UI font size; activates horizontal
  scrolling automatically only when total column width exceeds the viewport)
- Theme-aware Zebra Striping (odd/even row shading)
- Excel-like double-click column separator Auto-Fit + manual resize preservation
- Smart multi-type column header sorting with directional arrows
- Smart nested MouseWheel scroll chaining (`bind_smart_canvas_scroll`): scrolls inner
  Treeview/Text/Listbox while it has room, then seamlessly chains to the outer Canvas at top/bottom
"""
from __future__ import annotations

import re
import tkinter as tk
from tkinter import font as tkfont
from tkinter import ttk
from typing import Any, Callable, Dict, Optional, Set, Tuple

_SIZE_RE = re.compile(r"^([0-9]+(?:\.[0-9]+)?)\s*(B|KB|MB|GB)$", re.IGNORECASE)
_PHASE_RE = re.compile(r"^Phase\s+(\d+)$", re.IGNORECASE)
_NUM_RE = re.compile(r"^-?\d+(?:\.\d+)?$")
_ARROW_UP = "\u25b2"
_ARROW_DOWN = "\u25bc"


def default_smart_sort_key(raw_value: Any) -> Tuple[int, Any]:
    """Sort key supporting Phase numbers, file sizes, numbers, ISO dates/times, and text."""
    text = str(raw_value or "").strip()
    if not text or text == "-":
        return (3, "")
    m_phase = _PHASE_RE.match(text)
    if m_phase:
        return (0, int(m_phase.group(1)))
    m_size = _SIZE_RE.match(text)
    if m_size:
        num = float(m_size.group(1))
        unit = m_size.group(2).upper()
        mult = {"B": 1.0, "KB": 1024.0, "MB": 1024.0 ** 2, "GB": 1024.0 ** 3}[unit]
        return (0, num * mult)
    if _NUM_RE.match(text):
        return (0, float(text))
    return (1, text.lower())


class TreeviewEnhancer:
    """Attaches content-aware full column auto-fit, zebra striping, deselect, and sorting to a Treeview."""

    def __init__(
        self,
        tree: ttk.Treeview,
        *,
        theme_manager: Any = None,
        column_titles: Optional[Dict[str, str]] = None,
        sort_key_fns: Optional[Dict[str, Callable[[str], Any]]] = None,
        min_col_width: int = 52,
        max_col_width: int = 2400,
    ) -> None:
        self.tree = tree
        self.theme = theme_manager
        self._sort_key_fns = sort_key_fns or {}
        self._min_col_width = min_col_width
        self._max_col_width = max_col_width
        self._last_viewport_w: int = -1
        self._manual_resized_cols: Set[str] = set()
        self._dragging_sep_col: Optional[str] = None
        cols = list(tree["columns"])
        self._base_titles: Dict[str, str] = {}
        self._initial_widths: Dict[str, int] = {}
        for col in cols:
            if column_titles and col in column_titles:
                self._base_titles[col] = column_titles[col]
            else:
                existing = str(tree.heading(col, "text") or col)
                self._base_titles[col] = existing.rstrip(f" {_ARROW_UP}{_ARROW_DOWN}")
            try:
                self._initial_widths[col] = max(min_col_width, int(tree.column(col, "width")))
            except Exception:
                self._initial_widths[col] = 120
            # Disable ttk auto-stretch on every column so no column is ever squished below
            # its full text width; horizontal scrollbar activates automatically on overflow.
            try:
                self.tree.column(col, stretch=False)
            except Exception:
                pass
        self._sort_col: Optional[str] = None
        self._sort_ascending: bool = True
        self._bind_events()
        self.apply_theme_colors()
        if self.theme is not None and hasattr(self.theme, "register_treeview"):
            self.theme.register_treeview(self)
        try:
            self.tree.after_idle(self.sync_column_widths)
        except Exception:
            pass

    def _get_ui_font_size(self) -> int:
        if self.theme is not None:
            try:
                pt = int(getattr(self.theme, "ui_font_size", 0) or 0)
                if pt >= 8:
                    return pt
            except Exception:
                pass
        try:
            sz = abs(int(tkfont.nametofont("TkDefaultFont").cget("size")))
            if sz >= 8:
                return sz
        except Exception:
            pass
        return 10

    def _bind_events(self) -> None:
        self.tree.bind("<Button-1>", self._on_click, add="+")
        self.tree.bind("<ButtonRelease-1>", self._on_button_release, add="+")
        self.tree.bind("<Double-1>", self._on_double_click, add="+")
        self.tree.bind("<Configure>", self._on_configure, add="+")

    def _on_configure(self, event: tk.Event) -> None:
        vw = int(getattr(event, "width", 0) or 0)
        if vw > 1 and vw != self._last_viewport_w:
            self._last_viewport_w = vw
            self.sync_column_widths()

    def _measure_column_content_width(self, col_name: str, *, include_initial_floor: bool = False) -> int:
        cols = list(self.tree["columns"])
        if col_name not in cols:
            return self._min_col_width
        col_idx = cols.index(col_name)
        pt = self._get_ui_font_size()
        try:
            body_font = tkfont.Font(family="Segoe UI", size=pt)
        except Exception:
            body_font = tkfont.nametofont("TkDefaultFont")
        try:
            head_font = tkfont.Font(family="Segoe UI", size=pt, weight="bold")
        except Exception:
            head_font = body_font
        title = self._base_titles.get(col_name, col_name)
        best_px = head_font.measure(f"{title} {_ARROW_UP}") + 30
        if include_initial_floor:
            best_px = max(best_px, self._initial_widths.get(col_name, self._min_col_width))
        for iid in self.tree.get_children(""):
            vals = self.tree.item(iid, "values")
            if col_idx < len(vals):
                cell_txt = str(vals[col_idx] or "")
                if cell_txt:
                    w = body_font.measure(cell_txt) + 32
                    if w > best_px:
                        best_px = w
        return max(self._min_col_width, min(self._max_col_width, best_px))

    def sync_column_widths(self, *, respect_manual: bool = True) -> int:
        """
        Auto-fit EVERY column to its full header & cell text width at the active UI font size.
        - If total column width fits inside the viewport, expands the rightmost column to fill
          leftover space cleanly (no horizontal scroll needed).
        - If total column width exceeds the viewport, keeps every column at full content width
          so no text is clipped and the bottom horizontal scrollbar handles panning smoothly.
        """
        cols = list(self.tree["columns"])
        if not cols:
            return 0
        has_rows = bool(self.tree.get_children(""))
        widths: Dict[str, int] = {}
        for col in cols:
            if respect_manual and col in self._manual_resized_cols:
                try:
                    widths[col] = max(self._min_col_width, int(self.tree.column(col, "width")))
                except Exception:
                    widths[col] = self._measure_column_content_width(col, include_initial_floor=not has_rows)
            else:
                widths[col] = self._measure_column_content_width(col, include_initial_floor=not has_rows)

        try:
            viewport_w = int(self.tree.winfo_width())
        except Exception:
            viewport_w = 0

        total_w = sum(widths.values())
        last_col = cols[-1]
        if viewport_w > 20 and total_w < (viewport_w - 4):
            widths[last_col] = widths[last_col] + (viewport_w - 4 - total_w)

        for col in cols:
            target_w = widths[col]
            try:
                cur_w = int(self.tree.column(col, "width"))
                cur_stretch = bool(self.tree.column(col, "stretch"))
            except Exception:
                cur_w, cur_stretch = -1, True
            if cur_stretch or abs(target_w - cur_w) > 1:
                self.tree.column(col, width=target_w, minwidth=self._min_col_width, stretch=False)

        return sum(widths.values())

    def sync_last_column_width(self) -> int:
        """Backward-compatible alias that now auto-fits all columns responsively."""
        return self.sync_column_widths(respect_manual=True)

    def apply_theme_colors(self) -> None:
        if self.theme is not None and hasattr(self.theme, "current"):
            palette = self.theme.current
            even_bg = palette.get("row_even", palette.get("text_bg", "#0b1016"))
            odd_bg = palette.get("row_odd", palette.get("panel_bg", "#141d26"))
            fg = palette.get("text_fg", "#d2deea")
        else:
            even_bg, odd_bg, fg = "#0b1016", "#131c26", "#d2deea"
        self.tree.tag_configure("evenrow", background=even_bg, foreground=fg)
        self.tree.tag_configure("oddrow", background=odd_bg, foreground=fg)
        self.reapply_zebra_tags()

    def reapply_zebra_tags(self) -> None:
        for idx, iid in enumerate(self.tree.get_children("")):
            existing = [t for t in self.tree.item(iid, "tags") if t not in ("evenrow", "oddrow")]
            row_tag = "evenrow" if idx % 2 == 0 else "oddrow"
            existing.append(row_tag)
            self.tree.item(iid, tags=tuple(existing))
        self.sync_column_widths(respect_manual=True)

    def _resolve_col_name(self, col_id: str) -> Optional[str]:
        if not col_id or not col_id.startswith("#"):
            return None
        try:
            idx = int(col_id[1:]) - 1
        except ValueError:
            return None
        cols = list(self.tree["columns"])
        if 0 <= idx < len(cols):
            return cols[idx]
        return None

    def _on_click(self, event: tk.Event) -> None:
        region = self.tree.identify_region(event.x, event.y)
        self._dragging_sep_col = None
        if region == "heading":
            col_name = self._resolve_col_name(self.tree.identify_column(event.x))
            if col_name:
                self.sort_by_column(col_name)
            return
        if region == "separator":
            self._dragging_sep_col = self._resolve_col_name(self.tree.identify_column(event.x))
            return
        if not self.tree.identify_row(event.y):
            sel = self.tree.selection()
            if sel:
                self.tree.selection_remove(*sel)

    def _on_button_release(self, _event: tk.Event) -> None:
        if self._dragging_sep_col:
            self._manual_resized_cols.add(self._dragging_sep_col)
            self._dragging_sep_col = None

    def _on_double_click(self, event: tk.Event) -> Optional[str]:
        region = self.tree.identify_region(event.x, event.y)
        if region == "separator":
            self._dragging_sep_col = None
            col_name = self._resolve_col_name(self.tree.identify_column(event.x))
            if col_name:
                self._manual_resized_cols.discard(col_name)
                self.autofit_column(col_name)
            return "break"
        return None

    def autofit_column(self, col_name: str) -> int:
        cols = list(self.tree["columns"])
        if col_name not in cols:
            return 0
        self._manual_resized_cols.discard(col_name)
        final_w = self._measure_column_content_width(col_name, include_initial_floor=False)
        self.tree.column(col_name, width=final_w, minwidth=self._min_col_width, stretch=False)
        if col_name != cols[-1]:
            self.sync_column_widths(respect_manual=True)
        return final_w

    def autofit_all_columns(self) -> None:
        self._manual_resized_cols.clear()
        self.sync_column_widths(respect_manual=False)

    def sort_by_column(self, col_name: str, ascending: Optional[bool] = None) -> None:
        cols = list(self.tree["columns"])
        if col_name not in cols:
            return
        col_idx = cols.index(col_name)
        if ascending is not None:
            self._sort_ascending = bool(ascending)
        elif self._sort_col == col_name:
            self._sort_ascending = not self._sort_ascending
        else:
            self._sort_ascending = True
        self._sort_col = col_name
        key_fn = self._sort_key_fns.get(col_name, default_smart_sort_key)
        items = list(self.tree.get_children(""))

        def _row_key(iid: str) -> Any:
            vals = self.tree.item(iid, "values")
            raw = vals[col_idx] if col_idx < len(vals) else ""
            return key_fn(str(raw or ""))

        items.sort(key=_row_key, reverse=not self._sort_ascending)
        for new_idx, iid in enumerate(items):
            self.tree.move(iid, "", new_idx)
        arrow = f" {_ARROW_UP}" if self._sort_ascending else f" {_ARROW_DOWN}"
        for c in cols:
            base = self._base_titles.get(c, c)
            self.tree.heading(c, text=(base + arrow) if c == col_name else base)
        self.reapply_zebra_tags()


def attach_tree_scrollbars(
    container: tk.Widget,
    tree: ttk.Treeview,
) -> Tuple[ttk.Scrollbar, ttk.Scrollbar]:
    """Packs horizontal + vertical scrollbars around `tree` inside `container` without clipping."""
    hsb = ttk.Scrollbar(container, orient="horizontal", command=tree.xview)
    vsb = ttk.Scrollbar(container, orient="vertical", command=tree.yview)
    tree.configure(xscrollcommand=hsb.set, yscrollcommand=vsb.set)
    hsb.pack(side="bottom", fill="x")
    vsb.pack(side="right", fill="y")
    tree.pack(side="left", fill="both", expand=True)
    return vsb, hsb


def _is_descendant_of(widget: Optional[tk.Misc], ancestor: tk.Misc) -> bool:
    cur = widget
    while cur is not None:
        if cur == ancestor:
            return True
        cur = getattr(cur, "master", None)
    return False


def _find_inner_scrollable(widget: Optional[tk.Misc], outer_canvas: tk.Canvas) -> Optional[tk.Widget]:
    """Walk up from `widget` to `outer_canvas` looking for an inner vertically-scrollable widget."""
    cur = widget
    while cur is not None and cur != outer_canvas:
        if isinstance(cur, (ttk.Treeview, tk.Text, tk.Listbox, tk.Canvas)):
            return cur
        cur = getattr(cur, "master", None)
    return None


def bind_smart_canvas_scroll(
    canvas: tk.Canvas,
    content: tk.Widget,
    *,
    extra_roots: Tuple[tk.Widget, ...] = (),
) -> Callable[[], None]:
    """
    Install smart nested MouseWheel + Shift-MouseWheel scroll chaining on a scrollable `tk.Canvas`.

    - Runs BEFORE Tk class bindings via a dedicated bindtag placed at index 0 of every child widget.
    - When the cursor is over an inner scrollable widget (`ttk.Treeview`, `tk.Text`, `tk.Listbox`,
      nested `tk.Canvas`) that still has room to scroll in the requested direction, ONLY the inner
      widget scrolls.
    - When the inner widget has no overflow or has reached its top/bottom boundary, scrolling
      seamlessly continues to the outer `canvas`.
    - Prevents closed `Combobox`/`Spinbox` widgets from accidentally changing values during page scroll.
    - Supports `Shift+MouseWheel` for horizontal scrolling inside wide `Treeview`/`Text` widgets.
    """
    tag = f"LapoSmartScroll_{id(canvas)}"

    def _tag_recursive(root_widget: tk.Widget) -> None:
        stack = [root_widget]
        while stack:
            w = stack.pop()
            try:
                bt = w.bindtags()
                if tag not in bt:
                    w.bindtags((tag,) + tuple(bt))
                stack.extend(w.winfo_children())
            except Exception:
                continue

    def _refresh_bindings(_event: object = None) -> None:
        try:
            if not canvas.winfo_exists():
                return
            _tag_recursive(canvas)
            _tag_recursive(content)
            for ex in extra_roots:
                _tag_recursive(ex)
        except Exception:
            pass

    def _handle_wheel(event: tk.Event, *, linux_dir: int = 0, horizontal: bool = False) -> Optional[str]:
        try:
            if not canvas.winfo_exists() or not canvas.winfo_viewable():
                return None
        except Exception:
            return None

        if linux_dir != 0:
            direction = -1 if linux_dir < 0 else 1
            notches = 1
        else:
            raw_delta = int(getattr(event, "delta", 0) or 0)
            if raw_delta == 0:
                return None
            direction = -1 if raw_delta > 0 else 1
            notches = max(1, int(round(abs(raw_delta) / 120.0)))

        hovered: Optional[tk.Misc] = None
        try:
            px, py = canvas.winfo_pointerxy()
            hovered = canvas.winfo_containing(px, py)
        except Exception:
            hovered = getattr(event, "widget", None)

        if hovered is None:
            hovered = getattr(event, "widget", None)

        in_scope = _is_descendant_of(hovered, canvas) or any(_is_descendant_of(hovered, ex) for ex in extra_roots)
        if not in_scope:
            return None

        inner = _find_inner_scrollable(hovered, canvas)

        if horizontal:
            if inner is not None and hasattr(inner, "xview"):
                try:
                    left, right = inner.xview()
                    if (right - left) < 0.999:
                        inner.xview_scroll(direction * notches * 3, "units")
                        return "break"
                except Exception:
                    pass
            return "break"

        # 1. Try scrolling inner widget first if it has overflow AND hasn't hit the boundary
        if inner is not None and hasattr(inner, "yview"):
            try:
                top, bottom = inner.yview()
            except Exception:
                top, bottom = (0.0, 1.0)
            has_overflow = (bottom - top) < 0.999
            if has_overflow:
                can_scroll_up = direction < 0 and top > 0.0005
                can_scroll_down = direction > 0 and bottom < 0.9995
                if can_scroll_up or can_scroll_down:
                    step = direction * notches * (1 if isinstance(inner, ttk.Treeview) else 2)
                    try:
                        inner.yview_scroll(step, "units")
                    except Exception:
                        pass
                    return "break"

        # 2. Inner widget has no overflow or reached top/bottom -> seamlessly chain to outer canvas
        try:
            c_top, c_bottom = canvas.yview()
        except Exception:
            c_top, c_bottom = (0.0, 1.0)
        if (c_bottom - c_top) < 0.999:
            if (direction < 0 and c_top > 0.0005) or (direction > 0 and c_bottom < 0.9995):
                try:
                    canvas.yview_scroll(direction * notches * 3, "units")
                except Exception:
                    pass
        return "break"

    canvas.bind_class(tag, "<MouseWheel>", lambda e: _handle_wheel(e, horizontal=False))
    canvas.bind_class(tag, "<Shift-MouseWheel>", lambda e: _handle_wheel(e, horizontal=True))
    canvas.bind_class(tag, "<Button-4>", lambda e: _handle_wheel(e, linux_dir=-1, horizontal=False))
    canvas.bind_class(tag, "<Button-5>", lambda e: _handle_wheel(e, linux_dir=1, horizontal=False))
    canvas.bind_class(tag, "<Shift-Button-4>", lambda e: _handle_wheel(e, linux_dir=-1, horizontal=True))
    canvas.bind_class(tag, "<Shift-Button-5>", lambda e: _handle_wheel(e, linux_dir=1, horizontal=True))

    # Refresh tags after build completes and whenever pointer enters canvas (handles dynamic children)
    canvas.bind("<Enter>", _refresh_bindings, add="+")
    try:
        canvas.after_idle(_refresh_bindings)
    except Exception:
        pass

    def _cleanup(_event: object = None) -> None:
        for seq in (
            "<MouseWheel>",
            "<Shift-MouseWheel>",
            "<Button-4>",
            "<Button-5>",
            "<Shift-Button-4>",
            "<Shift-Button-5>",
        ):
            try:
                canvas.unbind_class(tag, seq)
            except Exception:
                pass

    canvas.bind("<Destroy>", _cleanup, add="+")
    return _refresh_bindings
