from caringcaribou.modules import send
from caringcaribou.utils import can_actions
from caringcaribou.utils.can_actions import CanActions
from caringcaribou.utils.iso15765_2 import IsoTp
from unittest import mock
import can
import unittest


class CanFdTestCase(unittest.TestCase):
    """Tests for the global CAN FD settings (the -fd and -brs flags), using a virtual bus"""

    ARB_ID = 0x123
    CHANNEL = "cc_test_can_fd"

    def setUp(self):
        self.saved_settings = (can_actions.DEFAULT_INTERFACE,
                               can_actions.CAN_FD_ENABLED,
                               can_actions.CAN_FD_BITRATE_SWITCH)
        can_actions.CAN_FD_ENABLED = False
        can_actions.CAN_FD_BITRATE_SWITCH = False
        self.receiver = can.Bus(interface="virtual", channel=self.CHANNEL, receive_own_messages=False)
        self.sender_bus = can.Bus(interface="virtual", channel=self.CHANNEL, receive_own_messages=False)
        with mock.patch.object(can_actions, "create_bus", return_value=self.sender_bus):
            self.can_wrap = CanActions(arb_id=self.ARB_ID, notifier_enabled=False)

    def tearDown(self):
        self.receiver.shutdown()
        self.sender_bus.shutdown()
        (can_actions.DEFAULT_INTERFACE,
         can_actions.CAN_FD_ENABLED,
         can_actions.CAN_FD_BITRATE_SWITCH) = self.saved_settings

    def _receive(self):
        msg = self.receiver.recv(1.0)
        self.assertIsNotNone(msg, "No message received")
        return msg

    def test_create_message_classic_by_default(self):
        msg = can_actions.create_message(self.ARB_ID, [1, 2, 3])
        self.assertFalse(msg.is_fd)
        self.assertFalse(msg.bitrate_switch)
        self.assertFalse(msg.is_extended_id)

    def test_create_message_fd_enabled(self):
        can_actions.CAN_FD_ENABLED = True
        msg = can_actions.create_message(self.ARB_ID, [1, 2, 3])
        self.assertTrue(msg.is_fd)
        self.assertFalse(msg.bitrate_switch)
        # Short CAN FD frames are not padded
        self.assertEqual(bytes([1, 2, 3]), bytes(msg.data))

    def test_create_message_bitrate_switch(self):
        can_actions.CAN_FD_ENABLED = True
        can_actions.CAN_FD_BITRATE_SWITCH = True
        msg = can_actions.create_message(self.ARB_ID, [1])
        self.assertTrue(msg.is_fd)
        self.assertTrue(msg.bitrate_switch)

    def test_create_message_pads_to_valid_fd_length(self):
        can_actions.CAN_FD_ENABLED = True
        msg = can_actions.create_message(self.ARB_ID, list(range(9)), padding=0xAA)
        self.assertEqual(12, len(msg.data))
        self.assertEqual(bytes(list(range(9)) + [0xAA] * 3), bytes(msg.data))
        msg = can_actions.create_message(self.ARB_ID, list(range(33)))
        self.assertEqual(48, len(msg.data))

    def test_create_message_remote_frame_is_never_fd(self):
        can_actions.CAN_FD_ENABLED = True
        msg = can_actions.create_message(self.ARB_ID, [], is_remote=True)
        self.assertFalse(msg.is_fd)

    def test_create_message_extended_id(self):
        msg = can_actions.create_message(0x12345, [1])
        self.assertTrue(msg.is_extended_id)

    def test_send_classic(self):
        self.can_wrap.send([1, 2, 3])
        msg = self._receive()
        self.assertEqual(self.ARB_ID, msg.arbitration_id)
        self.assertFalse(msg.is_fd)

    def test_send_fd(self):
        can_actions.CAN_FD_ENABLED = True
        can_actions.CAN_FD_BITRATE_SWITCH = True
        self.can_wrap.send([1, 2, 3])
        msg = self._receive()
        self.assertTrue(msg.is_fd)
        self.assertTrue(msg.bitrate_switch)

    def test_send_long_message_fd(self):
        can_actions.CAN_FD_ENABLED = True
        data = list(range(64))
        self.can_wrap.send(data)
        msg = self._receive()
        self.assertTrue(msg.is_fd)
        self.assertEqual(bytes(data), bytes(msg.data))

    def test_send_long_message_without_fd_fails(self):
        with self.assertRaises(IndexError):
            self.can_wrap.send(list(range(9)))

    def test_send_too_long_message_fd_fails(self):
        can_actions.CAN_FD_ENABLED = True
        with self.assertRaises(IndexError):
            self.can_wrap.send(list(range(65)))

    def test_isotp_send_message_fd(self):
        can_actions.CAN_FD_ENABLED = True
        with IsoTp(self.ARB_ID, 0x456, bus=self.sender_bus) as tp:
            tp.send_message([0x02, 0x10, 0x01], self.ARB_ID)
        msg = self._receive()
        self.assertTrue(msg.is_fd)
        self.assertEqual(bytes([0x02, 0x10, 0x01]), bytes(msg.data))

    def test_max_message_length(self):
        self.assertEqual(8, can_actions.max_message_length())
        can_actions.CAN_FD_ENABLED = True
        self.assertEqual(64, can_actions.max_message_length())

    def test_send_module_parse_fd_message(self):
        long_message = "0x123#" + ".".join(["ab"] * 12)
        with self.assertRaises(SystemExit):
            send.parse_messages([long_message], 0, False)
        can_actions.CAN_FD_ENABLED = True
        messages = send.parse_messages([long_message], 0, False)
        self.assertEqual([0xab] * 12, messages[0].data)


if __name__ == "__main__":
    unittest.main()
