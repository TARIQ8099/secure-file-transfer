from __future__ import annotations

import struct
import unittest

from relay import AttackController, _is_secure_record
from secure_records import CLIENT_TO_SERVER, RECORD_DATA, RECORD_METADATA

PREFIX = struct.Struct("!I")
HEADER = struct.Struct("!QBB")


def make_record(record_type: int = RECORD_METADATA, sequence: int = 0) -> bytes:
    # Synthetic frame for relay framing and mutation tests only. The dummy tag
    # is intentionally not cryptographically valid; end-to-end live tests prove
    # the real receiver rejects modified records.
    body = HEADER.pack(sequence, CLIENT_TO_SERVER, record_type) + b"I" * 16 + b"C" * 16 + b"T" * 32
    return PREFIX.pack(len(body)) + body


def make_json_frame() -> bytes:
    body = b'{"type":"client_key_exchange","version":1}'
    return PREFIX.pack(len(body)) + body


class RelayTests(unittest.TestCase):
    def test_json_handshake_frame_is_not_classified_as_secure_record(self) -> None:
        self.assertFalse(_is_secure_record(make_json_frame()))
        controller = AttackController("tamper-tag")
        frame = make_json_frame()
        self.assertEqual(controller.process(frame, "client-to-server"), frame)
        self.assertFalse(controller.done)

    def test_binary_record_is_classified_as_secure_record(self) -> None:
        self.assertTrue(_is_secure_record(make_record()))

    def test_each_tamper_mode_changes_exactly_one_byte_and_preserves_length(self) -> None:
        base = make_record()
        for mode in ("tamper-header", "tamper-iv", "tamper-ciphertext", "tamper-tag"):
            with self.subTest(mode=mode):
                changed = AttackController(mode).process(base, "client-to-server")
                self.assertIsNotNone(changed)
                assert changed is not None
                self.assertEqual(len(changed), len(base))
                differences = [i for i, (a, b) in enumerate(zip(base, changed)) if a != b]
                self.assertEqual(len(differences), 1)

    def test_tamper_skips_server_to_client_direction(self) -> None:
        frame = make_record()
        controller = AttackController("tamper-tag")
        self.assertEqual(controller.process(frame, "server-to-client"), frame)
        self.assertFalse(controller.done)

    def test_replay_duplicates_only_one_eligible_record(self) -> None:
        frame = make_record()
        controller = AttackController("replay")
        doubled = controller.process(frame, "client-to-server")
        self.assertEqual(doubled, frame + frame)
        self.assertEqual(controller.process(frame, "client-to-server"), frame)

    def test_drop_data_waits_for_data_record(self) -> None:
        controller = AttackController("drop-data")
        metadata = make_record(RECORD_METADATA, sequence=0)
        data = make_record(RECORD_DATA, sequence=1)
        self.assertEqual(controller.process(metadata, "client-to-server"), metadata)
        self.assertIsNone(controller.process(data, "client-to-server"))
        self.assertTrue(controller.done)

    def test_sequence_header_stays_readable_for_relay(self) -> None:
        frame = make_record(RECORD_DATA, sequence=123)
        self.assertEqual(struct.unpack("!Q", frame[4:12])[0], 123)


if __name__ == "__main__":
    unittest.main()
