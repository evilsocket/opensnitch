#
# pytest -v tests/test_service.py
#

import pytest
from PyQt6 import QtWidgets
import opensnitch.proto as proto
ui_pb2, ui_pb2_grpc = proto.import_()
from opensnitch.config import Config
from opensnitch.database import Database
from opensnitch.nodes import Nodes
from opensnitch.service import UIService
from tests.dialogs import ClientConfig

PEER = "unix:/tmp/osui.sock"

_service = None


@pytest.fixture
def service(qapp, monkeypatch):
    """UIService with no daemon connected.

    The tests share one instance and never destroy it, like the GUI does:
    creating a second one after the first was destroyed can crash Qt.
    """
    global _service
    monkeypatch.setattr(Nodes.instance(), "_nodes", {})
    # the user may have saved that the interception is paused
    get_bool = Config.getBool
    monkeypatch.setattr(Config, "getBool", lambda self, path, default_value=False:
        False if path == Config.DEFAULT_PERSIST_INTERCEPTION_STATE else get_bool(self, path, default_value))
    if _service is None:
        # keep using the DB opened by conftest.py, the other tests share it
        monkeypatch.setattr(Database.instance(), "initialize", lambda **kwargs: (True, None))
        # the tests expect the original texts, whatever the language of the system
        monkeypatch.setattr(UIService, "_init_translation", lambda self: None)
        # this thread purges the DB of the user, and keeps pytest from exiting
        monkeypatch.setattr(UIService, "_start_db_cleaner", lambda self: None)
        _service = UIService(qapp, on_exit=lambda: None, start_in_bg=True)
    yield _service
    if Nodes.instance().count() > 0:
        disconnect_daemon(_service)


def connect_daemon(service, fw_running):
    service._node_actions_trigger.emit({
        'action': service.NODE_ADD,
        'peer': PEER,
        'node_config': ui_pb2.ClientConfig(
            name=ClientConfig.name,
            version=ClientConfig.version,
            config=ClientConfig.config,
            isFirewallRunning=fw_running
        )
    })


def disconnect_daemon(service):
    service._node_actions_trigger.emit({'action': service.NODE_DELETE, 'peer': PEER})
    service._status_change_trigger.emit(False)


def assert_status(service, icon, tooltip):
    assert service._tray.toolTip() == tooltip
    assert service._tray.icon().cacheKey() == icon.cacheKey()


class TestTrayTooltip():

    def test_no_daemon(self, service):
        assert_status(service, service.off_icon, "OpenSnitch: Not running")

    def test_daemon_connected(self, service):
        connect_daemon(service, fw_running=True)
        assert_status(service, service.white_icon, "OpenSnitch: Running")

    def test_daemon_connected_with_interception_disabled(self, service):
        connect_daemon(service, fw_running=False)
        assert_status(service, service.pause_icon, "OpenSnitch: Disabled")

    def test_interception_toggled(self, service):
        connect_daemon(service, fw_running=True)
        service._stats_dialog._status_changed_trigger.emit(False)
        assert_status(service, service.pause_icon, "OpenSnitch: Disabled")
        service._stats_dialog._status_changed_trigger.emit(True)
        assert_status(service, service.white_icon, "OpenSnitch: Running")

    def test_daemon_disconnected(self, service):
        connect_daemon(service, fw_running=True)
        disconnect_daemon(service)
        assert_status(service, service.off_icon, "OpenSnitch: Not running")

    def test_main_window_opened(self, service):
        service._stats_dialog._shown_trigger.emit()
        assert_status(service, service.off_icon, "OpenSnitch: Not running")
        connect_daemon(service, fw_running=True)
        service._stats_dialog._shown_trigger.emit()
        assert_status(service, service.white_icon, "OpenSnitch: Running")
        service._stats_dialog._status_changed_trigger.emit(False)
        service._stats_dialog._shown_trigger.emit()
        assert_status(service, service.pause_icon, "OpenSnitch: Disabled")

    def test_alert_keeps_tooltip(self, service, monkeypatch):
        # don't show the notification on the desktop
        monkeypatch.setattr(service, "_has_desktop_notifications", lambda: (True, None))
        monkeypatch.setattr(service, "show_systray_msg", lambda *args, **kwargs: None)
        connect_daemon(service, fw_running=True)
        service._show_message_trigger.emit("title", "body", QtWidgets.QSystemTrayIcon.MessageIcon.NoIcon, 0)
        assert_status(service, service.alert_icon, "OpenSnitch: Running")
