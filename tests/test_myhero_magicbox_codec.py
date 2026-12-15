"""Verify the initialization against the recovered protobuf descriptor."""
from pathlib import Path
import struct
import unittest

from google.protobuf import descriptor_pb2, descriptor_pool, message_factory

from server.myhero_magicbox_codec import (
    MagicBoxCodecError, decode_magicbox_window_request, encode_magicbox_initialization,
)


class MagicBoxTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        descriptors = descriptor_pb2.FileDescriptorSet()
        descriptors.ParseFromString(Path('artifacts/recovered_protos/myhero_protocol.desc').read_bytes())
        pool = descriptor_pool.DescriptorPool()
        pending = list(descriptors.file)
        while pending:
            remaining = []
            for file in pending:
                try:
                    pool.Add(file)
                except TypeError:
                    remaining.append(file)
            if len(remaining) == len(pending):
                raise AssertionError('descriptor dependencies did not resolve')
            pending = remaining
        cls.Lottery = message_factory.GetMessageClass(pool.FindMessageTypeByName('command.userdata.LotteryAllGridData'))

    def test_minimal_unopened_grid_has_every_required_field(self):
        packet = encode_magicbox_initialization()
        self.assertEqual(packet.hex(), '0728000600080110093000')
        proto = self.Lottery()
        proto.ParseFromString(packet[5:])
        self.assertTrue(proto.IsInitialized())
        self.assertEqual((proto.quality, proto.gridNum, proto.openGridCost), (1, 9, 0))
        self.assertEqual((len(proto.openedGridData), len(proto.allGridData)), (0, 0))

    def test_quality_and_varints_round_trip_through_original_descriptor(self):
        for quality, count in ((1, 9), (2, 16), (3, 20)):
            packet = encode_magicbox_initialization(quality=quality, open_grid_cost=0xffffffff)
            self.assertEqual(struct.unpack_from('<H', packet, 3)[0], len(packet) - 5)
            proto = self.Lottery()
            proto.ParseFromString(packet[5:])
            self.assertTrue(proto.IsInitialized())
            self.assertEqual((proto.quality, proto.gridNum, proto.openGridCost), (quality, count, 0xffffffff))

    def test_invalid_inputs_and_unclosed_commands_are_rejected(self):
        for value in (0, 4, True, 1.5, '1'):
            with self.assertRaises(MagicBoxCodecError):
                encode_magicbox_initialization(quality=value)
        for value in (-1, 0x100000000, True, '0'):
            with self.assertRaises(MagicBoxCodecError):
                encode_magicbox_initialization(open_grid_cost=value)
        self.assertEqual(decode_magicbox_window_request(b'\x07\x30\x00'), 'open')
        self.assertEqual(decode_magicbox_window_request(b'\x07\x31\x00'), 'close')
        for packet in (b'\x07\x30', b'\x07\x30\x01', b'\x07\x31\x00\x00', b'\x07\x25\x00'):
            with self.assertRaises(MagicBoxCodecError):
                decode_magicbox_window_request(packet)
