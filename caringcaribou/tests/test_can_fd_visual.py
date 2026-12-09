"""
Visual tests for CAN FD support.

Each test sends frames through a virtual CAN bus, checks the received frames, and records them.
After the tests have run, an HTML report is written that draws every received frame: arbitration ID,
frame type (classic, FD, FD+BRS), data length and each data byte, with padding bytes highlighted.

The report is written to the directory in the CC_VISUAL_REPORT_DIR environment variable,
or to the system temp directory if it is not set.
"""
from caringcaribou.modules import send
from caringcaribou.utils import can_actions
from caringcaribou.utils.can_actions import CanActions
from caringcaribou.utils.iso15765_2 import IsoTp
from unittest import mock
import can
import html
import os
import tempfile
import unittest

REPORT_FILE_NAME = "can_fd_visual_report.html"

# Recorded frames: list of (test title, list of (frame, sent data length, check passed))
_recorded = []


def _report_path():
    directory = os.environ.get("CC_VISUAL_REPORT_DIR", tempfile.gettempdir())
    return os.path.join(directory, REPORT_FILE_NAME)


def _frame_type(msg):
    if msg.is_remote_frame:
        return "Remote", "remote"
    if not msg.is_fd:
        return "Classic CAN", "classic"
    if msg.bitrate_switch:
        return "CAN FD + BRS", "fd-brs"
    return "CAN FD", "fd"


def _render_frame(msg, sent_length, passed):
    label, css_class = _frame_type(msg)
    id_format = "0x{0:08X}" if msg.is_extended_id else "0x{0:03X}"
    id_kind = "extended" if msg.is_extended_id else "standard"
    cells = []
    for index, byte in enumerate(bytes(msg.data)):
        padding = " pad" if index >= sent_length else ""
        title = "byte {0}{1}".format(index, " (padding)" if padding else "")
        cells.append('<span class="byte{0}" title="{1}">{2:02X}</span>'.format(padding, title, byte))
    if not cells:
        cells.append('<span class="empty">no data</span>')
    padded = len(msg.data) - sent_length
    padding_note = " (+{0} padding)".format(padded) if padded > 0 else ""
    status = '<span class="ok">PASS</span>' if passed else '<span class="fail">FAIL</span>'
    return """
      <div class="frame {css}">
        <div class="head">
          <span class="id">{arb_id}</span><span class="idkind">{id_kind}</span>
          <span class="tag {css}">{label}</span>
          <span class="len">{length} bytes{padding_note}</span>
          {status}
        </div>
        <div class="bytes">{cells}</div>
      </div>""".format(css=css_class, arb_id=id_format.format(msg.arbitration_id), id_kind=id_kind,
                       label=label, length=len(msg.data), padding_note=padding_note,
                       status=status, cells="".join(cells))


def write_report():
    sections = []
    total = 0
    failed = 0
    for title, frames in _recorded:
        rendered = []
        for msg, sent_length, passed in frames:
            total += 1
            failed += 0 if passed else 1
            rendered.append(_render_frame(msg, sent_length, passed))
        sections.append('<section><h2>{0}</h2>{1}</section>'.format(html.escape(title), "".join(rendered)))
    summary = "{0} frames drawn, {1} failed checks".format(total, failed)
    page = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Caring Caribou - CAN FD visual test report</title>
<style>
  body {{ font-family: system-ui, sans-serif; margin: 2rem; color: #1d1d1f; background: #fafafa; }}
  h1 {{ font-size: 1.4rem; }} h2 {{ font-size: 1rem; margin: 1.6rem 0 .5rem; }}
  .summary {{ color: #555; }}
  .legend span {{ margin-right: 1rem; }}
  .frame {{ background: #fff; border: 1px solid #ddd; border-left: 6px solid #999;
            border-radius: 6px; padding: .6rem .8rem; margin: .4rem 0; }}
  .frame.classic {{ border-left-color: #7a7a7a; }} .frame.fd {{ border-left-color: #2f6fdb; }}
  .frame.fd-brs {{ border-left-color: #9b3fd1; }} .frame.remote {{ border-left-color: #c58a00; }}
  .head {{ display: flex; gap: .8rem; align-items: baseline; margin-bottom: .4rem; }}
  .id {{ font-family: ui-monospace, monospace; font-weight: 600; }}
  .idkind, .len {{ color: #666; font-size: .85rem; }}
  .tag {{ font-size: .75rem; padding: .1rem .45rem; border-radius: 99px; color: #fff; background: #7a7a7a; }}
  .tag.fd {{ background: #2f6fdb; }} .tag.fd-brs {{ background: #9b3fd1; }} .tag.remote {{ background: #c58a00; }}
  .ok {{ color: #1a7f37; font-weight: 600; margin-left: auto; }}
  .fail {{ color: #cf222e; font-weight: 600; margin-left: auto; }}
  .bytes {{ display: flex; flex-wrap: wrap; gap: 3px; }}
  .byte {{ font-family: ui-monospace, monospace; font-size: .8rem; width: 1.9rem; text-align: center;
           padding: .15rem 0; border-radius: 3px; background: #e8eefb; }}
  .byte.pad {{ background: repeating-linear-gradient(45deg, #fde7c4, #fde7c4 4px, #fbd89f 4px, #fbd89f 8px); }}
  .empty {{ color: #888; font-size: .85rem; }}
</style></head>
<body>
<h1>Caring Caribou &mdash; CAN FD visual test report</h1>
<p class="summary">{summary}</p>
<p class="legend"><span class="tag">Classic CAN</span><span class="tag fd">CAN FD</span>
<span class="tag fd-brs">CAN FD + BRS</span><span class="tag remote">Remote</span>
<span class="byte">AB</span> data byte <span class="byte pad">00</span> padding</p>
{sections}
</body></html>
""".format(summary=summary, sections="\n".join(sections))
    path = _report_path()
    with open(path, "w", encoding="utf-8") as report:
        report.write(page)
    return path


def tearDownModule():
    path = write_report()
    print("\nCAN FD visual report written to {0}".format(path))


class CanFdVisualTestCase(unittest.TestCase):
    """Sends frames with different CAN FD settings and draws the received frames"""

    ARB_ID = 0x123
    CHANNEL = "cc_test_can_fd_visual"

    def setUp(self):
        self.saved_settings = (can_actions.CAN_FD_ENABLED, can_actions.CAN_FD_BITRATE_SWITCH)
        can_actions.CAN_FD_ENABLED = False
        can_actions.CAN_FD_BITRATE_SWITCH = False
        self.receiver = can.Bus(interface="virtual", channel=self.CHANNEL)
        self.sender_bus = can.Bus(interface="virtual", channel=self.CHANNEL)
        with mock.patch.object(can_actions, "create_bus", return_value=self.sender_bus):
            self.can_wrap = CanActions(arb_id=self.ARB_ID, notifier_enabled=False)
        self.frames = []
        _recorded.append((self.shortDescription() or self.id(), self.frames))

    def tearDown(self):
        self.receiver.shutdown()
        self.sender_bus.shutdown()
        can_actions.CAN_FD_ENABLED, can_actions.CAN_FD_BITRATE_SWITCH = self.saved_settings

    def send_and_check(self, data, expected_length, is_fd, bitrate_switch, **kwargs):
        """Sends 'data', receives the frame, records it in the report and checks it"""
        self.can_wrap.send(data, **kwargs)
        msg = self.receiver.recv(1.0)
        self.assertIsNotNone(msg, "No message received")
        passed = (msg.is_fd == is_fd and msg.bitrate_switch == bitrate_switch
                  and len(msg.data) == expected_length and bytes(msg.data[:len(data)]) == bytes(data))
        self.frames.append((msg, len(data), passed))
        self.assertTrue(passed, "Unexpected frame: {0}".format(msg))
        return msg

    def test_classic_frames(self):
        """Classic CAN (no flags): standard and extended IDs, sent as-is"""
        self.send_and_check([0xC0, 0xFF, 0xEE], 3, is_fd=False, bitrate_switch=False)
        self.send_and_check(list(range(8)), 8, is_fd=False, bitrate_switch=False, arb_id=0x18DA10F1)

    def test_fd_frames(self):
        """-fd: every frame is CAN FD, up to 64 bytes"""
        can_actions.CAN_FD_ENABLED = True
        self.send_and_check([0x02, 0x10, 0x03], 3, is_fd=True, bitrate_switch=False)
        self.send_and_check(list(range(64)), 64, is_fd=True, bitrate_switch=False)

    def test_fd_brs_frames(self):
        """-brs: CAN FD frames with the bit rate switch flag set"""
        can_actions.CAN_FD_ENABLED = True
        can_actions.CAN_FD_BITRATE_SWITCH = True
        self.send_and_check([0x11] * 8, 8, is_fd=True, bitrate_switch=True)
        self.send_and_check([0x22] * 16, 16, is_fd=True, bitrate_switch=True)

    def test_fd_padding(self):
        """-fd: lengths that CAN FD does not allow are padded up to the next valid length"""
        can_actions.CAN_FD_ENABLED = True
        for length, padded_length in [(9, 12), (13, 16), (21, 24), (25, 32), (33, 48), (49, 64)]:
            msg = self.send_and_check([0xAB] * length, padded_length, is_fd=True, bitrate_switch=False)
            self.assertEqual(bytes(padded_length - length), bytes(msg.data[length:]))

    def test_isotp_over_fd(self):
        """-fd: ISO-TP single frame (UDS DiagnosticSessionControl) sent inside a CAN FD frame"""
        can_actions.CAN_FD_ENABLED = True
        request = [0x02, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00]
        with IsoTp(self.ARB_ID, 0x456, bus=self.sender_bus) as tp:
            tp.send_message(request, self.ARB_ID)
        msg = self.receiver.recv(1.0)
        self.assertIsNotNone(msg, "No message received")
        passed = msg.is_fd and bytes(msg.data) == bytes(request)
        self.frames.append((msg, len(request), passed))
        self.assertTrue(passed)

    def test_send_module_fd_message(self):
        """-fd: the send module parses a 12 byte message, which is sent as one CAN FD frame"""
        can_actions.CAN_FD_ENABLED = True
        message = send.parse_messages(["0x7DF#" + ".".join(["5a"] * 12)], 0, False)[0]
        self.send_and_check(message.data, 12, is_fd=True, bitrate_switch=False, arb_id=message.arb_id)


if __name__ == "__main__":
    unittest.main()
