"""The single worker roster (client/server_scripts/two_hop/modules.json).

Server-side scripts deliberately do not duplicate the roster; tests read it
from the same constant the application embeds and reads at runtime.
"""
import json
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[2] / "server_scripts/two_hop"
ROSTER = json.loads((SCRIPTS / "modules.json").read_text(encoding="utf-8"))
BUNDLE = tuple(ROSTER["bundle"])
DELIVERY = tuple(ROSTER["delivery"])
CONTEXT = tuple(ROSTER["context"])
# Historical name kept for the bootstrap/acceptance fixtures.
MODULES = BUNDLE
