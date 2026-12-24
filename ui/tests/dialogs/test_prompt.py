#
# Tests of the pop-up that asks what to do with a connection
# (opensnitch/dialogs/prompt/).
#
# How to run them, from the ui/ directory:
#
#   HOME=$(mktemp -d) QT_QPA_PLATFORM=offscreen pytest -v tests/dialogs/test_prompt.py
#
#   - HOME: the UI reads and writes ~/.config/opensnitch/settings.conf, and other
#     tests of this directory delete it. A temporary HOME protects your settings.
#   - QT_QPA_PLATFORM=offscreen: don't open windows on your desktop.
#   - pytest-qt must be installed, and opensnitch/proto/ui_pb2*.py generated.
#
# How they work: connection() builds a fake connection with the fields that the
# daemon sends. The tests render it with the same functions as the pop-up, and
# compare the text that the user can read, not the HTML behind it. They need
# neither the daemon nor root.
#
# What they cover:
#
#   TestMarkupFromTheProcess
#     A process chooses its own name, command line, working directory, and
#     environment. If the pop-up renders them as HTML, "<!--" hides everything
#     after it, and the user allows a connection without seeing what made it.
#
from types import SimpleNamespace

import pytest
from PyQt6 import QtGui, QtWidgets

import opensnitch.proto as proto
proto.import_()

from opensnitch.config import Config
from opensnitch.dialogs.prompt import details, utils
from opensnitch.dialogs.prompt.dialog import PromptDialog

PEER = "unix:/tmp/osui.sock"

# A sandbox launcher. "3<" starts an HTML tag if it isn't escaped.
SANDBOX_ARGS = [
    "/usr/bin/pasta", "--config-net", "-4", "-t", "none", "-u", "none",
    "-T", "none", "-U", "none", "--no-map-gw", "--map-host-loopback", "none",
    "-D", "1.1.1.1", "--", "/bin/sh", "-c",
    'exec 3< "$1" && rm "$1" && shift && exec "$@"', "sh",
    "/run/user/1000/sandbox-tokens.ezzYSE", "/usr/bin/bwrap",
    "--ro-bind", "/usr", "/usr", "--unshare-all", "--share-net",
    "--", "/usr/bin/git", "push", "https://github.com/someone/private.git",
]


def connection(args=SANDBOX_ARGS, **kwargs):
    fields = dict(
        protocol="tcp", src_ip="192.168.8.8", src_port=33064,
        dst_ip="172.182.252.137", dst_host="api.github.com", dst_port=443,
        user_id=1000, process_id=993538, process_path="/usr/bin/pasta.avx2",
        process_cwd="/tmp", process_args=args, process_env={},
        process_checksums={Config.OPERAND_PROCESS_HASH_MD5: ""},
        process_tree=[],
    )
    fields.update(kwargs)
    return SimpleNamespace(**fields)


@pytest.fixture
def prompt(qtbot):
    dialog = PromptDialog(appicon=QtGui.QIcon())
    dialog._peer = PEER
    dialog._hostname = "host"
    yield dialog
    dialog.hide()
    dialog.deleteLater()


def show(prompt, con):
    prompt.hide()
    prompt._con = con
    prompt.reset_widgets()
    prompt._render_connection(con)
    prompt.show()
    QtWidgets.QApplication.processEvents()


def details_text(con):
    """what the user reads after clicking on the (i) button"""
    view = QtWidgets.QPlainTextEdit()
    details.render(PEER, view, con)
    return view.toPlainText()


def html_text(html):
    """what the user reads when a label or a tooltip renders html"""
    document = QtGui.QTextDocument()
    document.setHtml(html)
    return document.toPlainText()


class TestMarkupFromTheProcess():

    def test_details_show_the_whole_command_line(self, qtbot):
        assert " ".join(SANDBOX_ARGS) in details_text(connection())

    def test_details_escape_every_field(self, qtbot):
        text = details_text(connection(
            process_path="/tmp/<!--path", process_cwd="/tmp/<!--cwd",
            process_env={"<!--key": "<!--value"},
            process_tree=[SimpleNamespace(key="/tmp/<!--tree", value=1)],
        ))
        for field in ("path", "cwd", "key", "value", "tree"):
            assert "<!--" + field in text

    def test_message_keeps_the_destination(self, qtbot):
        message = utils.get_popup_message(True, PEER, "host", "a<!--", connection())
        assert html_text(message) == \
            "a<!-- is connecting to api.github.com on TCP port 443"

    def test_message_escapes_the_destination(self, qtbot):
        for port, protocol in ((443, "tcp"), (0, "icmp"), (53, "udp")):
            con = connection(dst_host="<!--host", dst_port=port, protocol=protocol)
            message = utils.get_popup_message(True, PEER, "host", "curl", con)
            assert "<!--host" in html_text(message)

    def test_message_escapes_the_node_name(self, qtbot):
        message = utils.get_popup_message(False, "ipv4:10.0.0.2", "<!--node", "curl", connection())
        assert "<!--node" in html_text(message)

    def test_tooltips_show_the_text_as_is(self, prompt):
        show(prompt, connection(process_path="/tmp/<b></b><!--path", process_cwd="/tmp/<b></b><!--cwd"))
        assert "/tmp/<b></b><!--path" in html_text(prompt.appPathLabel.toolTip())
        assert "/tmp/<b></b><!--cwd" in html_text(prompt.cwdLabel.toolTip())
