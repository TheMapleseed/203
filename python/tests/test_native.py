"""Smoke tests for fips203_tunnel_native.

Run from repo root after editable install::

    pip install -e .
    python -m unittest discover -s python/tests -v

Or: ``PYTHONPATH=python python -m unittest discover -s python/tests -v``
"""
from __future__ import annotations

import os
import unittest

import fips203_tunnel_native as ft


class TestMlkem(unittest.TestCase):
    def test_sizes(self) -> None:
        s = ft.get_sizes()
        self.assertEqual(s["MLKEM768_EK_SIZE"], 1184)
        self.assertEqual(s["MLKEM768_DK_SIZE"], 2400)
        self.assertEqual(s["MLKEM768_CT_SIZE"], 1088)
        self.assertEqual(s["MLKEM768_SS_SIZE"], 32)
        self.assertEqual(s["MLKEM_SEED_SIZE"], 32)

    def test_roundtrip(self) -> None:
        seed = os.urandom(32)
        kp = ft.mlkem768_keygen(seed)
        self.assertEqual(len(kp["ek"]), 1184)
        self.assertEqual(len(kp["dk"]), 2400)
        m = os.urandom(32)
        enc = ft.mlkem768_encaps(kp["ek"], m)
        self.assertEqual(len(enc["ct"]), 1088)
        self.assertEqual(len(enc["ss"]), 32)
        ss2 = ft.mlkem768_decaps(enc["ct"], kp["dk"])
        self.assertEqual(ss2, enc["ss"])


class TestTunnelAsciiMsgpackOnly(unittest.TestCase):
    """Tunnel frames are MsgPack strings only; ASCII bytes round-trip exactly (spacing preserved)."""

    def _session(self) -> bytearray:
        tf = ft.get_tunnel_frame_sizes()
        st = bytearray(tf["SESSION_STATE_BYTES"])
        st[0:32] = bytes([0x42] * 32)
        st[32:64] = bytes([0x43] * 32)
        st[64:96] = st[0:32]
        st[96:128] = st[32:64]
        st[128:140] = bytes([0x44] * 12)
        st[140:152] = st[128:140]
        return st

    def test_sizes(self) -> None:
        tf = ft.get_tunnel_frame_sizes()
        self.assertEqual(tf["SESSION_STATE_BYTES"], 200)
        self.assertEqual(tf["SESSION_PACKED_BYTES"], 216)
        self.assertEqual(tf["MAX_MSG"], 4096)
        self.assertEqual(tf["TAG"], 16)
        self.assertEqual(tf["SESSION_PACK_HEADER_U32_BE_0"], 0x46323033)
        self.assertEqual(tf["SESSION_PACK_HEADER_U32_BE_1"], 0x53310001)

    def test_ascii_roundtrip_preserves_spacing(self) -> None:
        st = self._session()
        for line in (
            b"",
            b"a",
            b"  spaced   words  ",
            b'hello "world"  ',
            b"x" * 2000,
        ):
            with self.subTest(line=line[:32]):
                wire = ft.tunnel_send_ascii_line(st, line)
                out = ft.tunnel_recv_ascii_line(st, wire)
                self.assertEqual(out, line)

    def test_frame_and_pack(self) -> None:
        tf = ft.get_tunnel_frame_sizes()
        st = self._session()
        plain = b"second"
        wire2 = ft.tunnel_send_ascii_line(st, plain)
        out2 = ft.tunnel_recv_ascii_line(st, wire2)
        self.assertEqual(out2, plain)

        packed = ft.tunnel_session_pack(bytes(st))
        self.assertEqual(len(packed), tf["SESSION_PACKED_BYTES"])
        st2 = ft.tunnel_session_unpack(packed)
        self.assertEqual(st2, bytes(st))


if __name__ == "__main__":
    unittest.main()
