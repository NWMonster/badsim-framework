"""Modular Textual widgets for the BadSIM Console TUI."""

from badsim_framework.tui.widgets.apdu_table import ApduFlowPanel
from badsim_framework.tui.widgets.atr_scroller import AtrScroller
from badsim_framework.tui.widgets.bip_runner import BipRunner
from badsim_framework.tui.widgets.controls import DEFAULT_CONTROL_TABS, ControlsPanel, ControlTab
from badsim_framework.tui.widgets.event_log import EventLogPanel
from badsim_framework.tui.widgets.file_tree import FileTree, FileTreePanel
from badsim_framework.tui.widgets.inspector import InspectorPanel
from badsim_framework.tui.widgets.menu_bar import MenuBar, MenuTitle
from badsim_framework.tui.widgets.pa_builder import PaBuilder
from badsim_framework.tui.widgets.proactive_tree import ProactivePanel, ProactiveTree
from badsim_framework.tui.widgets.status_bar import StatusBar
from badsim_framework.tui.widgets.vim_keys import VimRichLog, VimScroll

__all__ = [
    "DEFAULT_CONTROL_TABS",
    "ApduFlowPanel",
    "AtrScroller",
    "BipRunner",
    "ControlTab",
    "ControlsPanel",
    "EventLogPanel",
    "FileTree",
    "FileTreePanel",
    "InspectorPanel",
    "MenuBar",
    "MenuTitle",
    "PaBuilder",
    "ProactivePanel",
    "ProactiveTree",
    "StatusBar",
    "VimRichLog",
    "VimScroll",
]
