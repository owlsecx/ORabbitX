from __future__ import annotations

from .interactive import module_compare
import sys
import time

from .colours import C, clear, color, no_color, pause, terminal_width
from .identity import __website__
from .interactive import module_about, module_audit_conf, module_audit_definitions, module_audit_root, module_category_view, module_demo, module_hardening_template, module_rules, module_scan_local, module_settings
from .ui import banner, err, warn

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit Config File",   "rabbitmq.conf / rabbitmq.config"),
    ("2",  C.GREEN,   "Audit Definitions",   "definitions.json export"),
    ("3",  C.GREEN,   "Audit Offline Root",  "discover & audit a mounted tree"),
    ("4",  C.GREEN,   "Scan This Host",      "find configs under /etc /var/lib ..."),
    ("5",  C.CYAN,    "Category View",       "re-show last findings by category"),
    ("6",  C.MAGENTA, "Hardened Template",   "secure baseline rabbitmq.conf"),
    ("7",  C.MAGENTA, "Rule Catalogue",      "IDs, severity, CWE, ATT&CK"),
    ("8",  C.BLUE,    "Self-Test Demo",      "vulnerable vs hardened config"),
    ("C",  C.CYAN,    "Compare Reports",      "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",            "thresholds, filters, save dir ..."),
    ("A",  C.YELLOW,  "About",               "version & scoring model"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_audit_conf,
    "2":  module_audit_definitions,
    "3":  module_audit_root,
    "4":  module_scan_local,
    "5":  module_category_view,
    "6":  module_hardening_template,
    "7":  module_rules,
    "8":  module_demo,
    "C": module_compare, "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
