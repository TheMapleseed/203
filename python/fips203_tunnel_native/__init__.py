"""
fips203-tunnel-native — ML-KEM-768 and FIPS203 tunnel over **MessagePack string frames only**.

Tunnel **application data** is **7-bit ASCII** lines, encoded as **one MessagePack string object
per frame** (same as ``fips203_tunnel`` stdin). There is no API to seal arbitrary binary as
tunnel payload: use ``tunnel_send_ascii_line`` / ``tunnel_recv_ascii_line`` only.

Mutable session state: ``bytearray`` of length ``get_tunnel_frame_sizes()[\"SESSION_STATE_BYTES\"]``
(200 bytes).
"""

from __future__ import annotations

from fips203_tunnel_native._fips203 import (
    get_sizes,
    get_tunnel_frame_sizes,
    mlkem768_decaps,
    mlkem768_encaps,
    mlkem768_keygen,
    tunnel_recv_ascii_line,
    tunnel_send_ascii_line,
    tunnel_session_pack,
    tunnel_session_unpack,
)

__all__ = [
    "get_sizes",
    "get_tunnel_frame_sizes",
    "mlkem768_decaps",
    "mlkem768_encaps",
    "mlkem768_keygen",
    "tunnel_recv_ascii_line",
    "tunnel_send_ascii_line",
    "tunnel_session_pack",
    "tunnel_session_unpack",
]

__version__ = "0.1.0"
