"""Controller tests. Human presence (a person typing the confirmation code at a
terminal) is replaced in-process by a recording stand-in; the real
TerminalPresence is exercised directly in test_shared_host.py."""
import os

from . import fixtures  # noqa: F401  (puts scripts/ on sys.path)

os.environ["FACTORY_NOTIFY"] = "0"   # no desktop notifications from test controllers

from factory_lib import approvals


class RecordingPresence:
    def __init__(self):
        self.calls = []

    def verify(self, summary, code):
        self.calls.append({"summary": list(summary), "code": code})
        return {"channel": "test", "confirmed_code": code}


PRESENCE = RecordingPresence()
approvals.PRESENCE = PRESENCE
