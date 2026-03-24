"""
fips203-tunnel-native — ML-KEM-768 and FIPS203TUNNEL-GCM frame helpers (CPython extension).

Mutable tunnel session state for seal/open: use ``bytearray`` of length
``get_tunnel_frame_sizes()[\"SESSION_STATE_BYTES\"]`` (200), same as Node Buffers.
"""

from __future__ import annotations

from fips203_tunnel_native._fips203 import (
    get_sizes,
    get_tunnel_frame_sizes,
    mlkem768_decaps,
    mlkem768_encaps,
    mlkem768_keygen,
    tunnel_frame_open,
    tunnel_frame_seal,
    tunnel_session_pack,
    tunnel_session_unpack,
)

__all__ = [
    "get_sizes",
    "get_tunnel_frame_sizes",
    "mlkem768_decaps",
    "mlkem768_encaps",
    "mlkem768_keygen",
    "tunnel_frame_open",
    "tunnel_frame_seal",
    "tunnel_session_pack",
    "tunnel_session_unpack",
]

__version__ = "0.1.0"
