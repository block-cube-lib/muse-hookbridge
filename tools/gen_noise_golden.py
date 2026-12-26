#!/usr/bin/env python3
"""Generate golden vectors from the official Muse Gadget SDK Python
reference implementation (Apache-2.0), for byte-for-byte comparison with
the TypeScript port in this repository.

Usage:
    MUSE_GADGET_SDK=/path/to/muse-gadget-sdk python3 tools/gen_noise_golden.py \
        > test/vectors/noise-golden-v1.json

Set MUSE_GADGET_SDK to a checkout of the official muse-gadget-sdk
repository. Not part of the shipped Worker code.
"""
import json
import os
import sys

SDK = os.environ.get("MUSE_GADGET_SDK")
if not SDK:
    sys.exit("Set MUSE_GADGET_SDK to a checkout of the official muse-gadget-sdk repository.")
sys.path.insert(0, os.path.join(SDK, "linux", "src"))

from musegadget.noise import _proto as P
from musegadget.noise import framing as F
from musegadget.noise import envelope as E
from musegadget.noise import noise_xx as N
from musegadget.noise import transport as T
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import serialization


def hx(b: bytes) -> str:
    return b.hex()


def fixed_keypair(priv: bytes):
    pk = x25519.X25519PrivateKey.from_private_bytes(priv)
    pub = pk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return N._X25519KeyPair(private_key=pk, public_key_bytes=pub)


V = {}

# --- _proto primitives -----------------------------------------------------
V["varint"] = [
    {"value": str(v), "hex": hx(P.encode_varint(v))}
    for v in [0, 1, 127, 128, 300, 16383, 16384, 2**32 - 1, 2**32, 2**63 - 1, 2**63, 2**64 - 1]
]
V["int64_field"] = [
    {"field": f, "value": str(v), "hex": hx(P.int64_field(f, v))}
    for f, v in [(1, 0), (1, -1), (3, 123456789), (2, -(2**63)), (2, 2**63 - 1)]
]
V["uint32_field"] = [{"field": 2, "value": 300, "hex": hx(P.uint32_field(2, 300))}]
V["int32_field"] = [
    {"field": 1, "value": v, "hex": hx(P.int32_field(1, v))} for v in [200, -1, -404]
]
V["string_field"] = [{"field": 1, "value": "hello", "hex": hx(P.string_field(1, "hello"))}]
V["bytes_field"] = [{"field": 4, "value_hex": "00ff10", "hex": hx(P.bytes_field(4, bytes.fromhex("00ff10")))}]

# --- framing -----------------------------------------------------------------
frames_cases = []
for cid, payload_hex in [(0, ""), (1, "616263"), (-1, "00"), (1234567890123, "ff" * 10)]:
    fr = F.NoiseTransportFrame(chunk_id=cid, chunk_index=0, total_chunks=1, payload=bytes.fromhex(payload_hex))
    frames_cases.append({"chunk_id": str(cid), "chunk_index": 0, "total_chunks": 1,
                         "payload_hex": payload_hex, "hex": hx(F.encode_noise_frame(fr))})
fr = F.NoiseTransportFrame(chunk_id=-42, chunk_index=2, total_chunks=3, payload=b"xy")
frames_cases.append({"chunk_id": "-42", "chunk_index": 2, "total_chunks": 3,
                     "payload_hex": "7879", "hex": hx(F.encode_noise_frame(fr))})
V["noise_frame"] = frames_cases

big = bytes(range(256)) * 300  # 76800 bytes -> 2 chunks
enc = F.encode_noise_frames(big, chunk_id=777)
V["noise_frames_multichunk"] = {"chunk_id": "777", "payload_hex": hx(big),
                                "frames": [hx(f) for f in enc]}
enc_empty = F.encode_noise_frames(b"", chunk_id=-5)
V["noise_frames_empty"] = {"chunk_id": "-5", "frames": [hx(f) for f in enc_empty]}

# --- envelope ------------------------------------------------------------------
hdr = E.Header(key="Content-Type", value="application/json")
V["header"] = {"key": "Content-Type", "value": "application/json", "hex": hx(E.encode_header(hdr))}

req = E.ApplicationRequest(verb="POST", path="/chat/stream",
                           headers=[hdr, E.Header(key="x-app-id", value="musegadget")],
                           body=b'{"message":"hi"}', end_body=True)
V["application_request"] = {"hex": hx(E.encode_application_request(req))}

resp = E.ApplicationResponse(status=200, headers=[hdr], body=b'{"accepted":true}', end_body=True)
V["application_response"] = {"hex": hx(E.encode_application_response(resp))}

V["body_chunk"] = {"hex": hx(E.encode_body_chunk(E.BodyChunk(data=b"abc", end_body=True)))}
V["reset"] = {"hex": hx(E.encode_reset(E.Reset(code=E.ResetCode.CANCELLED, reason="request ended")))}

sf = E.ServiceFrame.request(7, req)
V["service_frame_request"] = {"hex": hx(E.encode_service_frame(sf))}
sf2 = E.ServiceFrame.response(9, resp)
V["service_frame_response"] = {"hex": hx(E.encode_service_frame(sf2))}
sf3 = E.ServiceFrame.body_chunk(3, E.BodyChunk(data=b"zz", end_body=False))
V["service_frame_body_chunk"] = {"hex": hx(E.encode_service_frame(sf3))}
sf4 = E.ServiceFrame.reset(4, E.Reset(code=E.ResetCode.TIMEOUT, reason="slow"))
V["service_frame_reset"] = {"hex": hx(E.encode_service_frame(sf4))}

sr = E.ServiceRequest(service=E.ServiceType.SERVICE_GADGET, payload=E.encode_service_frame(sf))
V["service_request_gadget"] = {"hex": hx(E.encode_service_request(sr))}
sr0 = E.ServiceRequest(service=E.ServiceType.SERVICE_DAEMON, payload=b"\x01\x02")
V["service_request_daemon"] = {"hex": hx(E.encode_service_request(sr0))}
sresp = E.ServiceResponse(payload=E.encode_service_frame(sf2))
V["service_response"] = {"hex": hx(E.encode_service_response(sresp))}

# --- CipherState known-answer ---------------------------------------------------
cs = N.CipherState()
key = bytes(range(32))
cs.initialize_key(key)
ct1 = cs.encrypt_with_ad(b"ad", b"hello noise")
ct2 = cs.encrypt_with_ad(b"", b"")
V["cipher_state"] = {"key_hex": hx(key), "cases": [
    {"ad_hex": hx(b"ad"), "pt_hex": hx(b"hello noise"), "ct_hex": hx(ct1)},
    {"ad_hex": "", "pt_hex": "", "ct_hex": hx(ct2)},
]}
V["nonce_iv"] = [{"nonce": str(n), "hex": hx(N.build_nonce_iv(n))} for n in [0, 1, 258, 2**64 - 1]]

# --- full Noise XX handshake with fixed keys --------------------------------------
IE = bytes(range(1, 33))          # initiator ephemeral private
IS = bytes(range(33, 65))         # initiator static private
RE = bytes(range(65, 97))         # responder ephemeral private
RS = bytes(range(97, 129))        # responder static private
RESP_PAYLOAD = b"server-hello"

init_keys = [fixed_keypair(IE), fixed_keypair(IS)]
resp_keys = [fixed_keypair(RE), fixed_keypair(RS)]
orig_gen = N._generate_x25519_key_pair

initiator = N.NoiseXXInitiator()
responder = N.NoiseXXResponder(payload=RESP_PAYLOAD)

N._generate_x25519_key_pair = lambda: init_keys.pop(0)
initiator.initialize()
msg1 = initiator.write_message1()

N._generate_x25519_key_pair = lambda: resp_keys.pop(0)
responder.initialize()
msg2 = responder.read_message1_and_write_message2(msg1)

N._generate_x25519_key_pair = lambda: fixed_keypair(IS)
payload_seen = initiator.read_message2(msg2)
msg3 = initiator.write_message3()
responder.read_message3(msg3)

INIT_HASH = initiator.handshake_hash()
RESP_HASH = responder.handshake_hash()
REMOTE_STATIC = initiator.remote_static_public_key()
i_send, i_recv = initiator.split()
r_send, r_recv = responder.split()   # responder split returns (send, recv): swapped vs initiator

# Transport over the split ciphers: initiator -> responder request. The
# normally-random framing chunk id is fixed so the bytes are comparable.
# The receiving side decrypts with its recv cipher and decodes the
# ServiceRequest envelope (as the VM-side test doubles in the reference
# test-suite do); NoiseTransport.decrypt_frame is for the response
# direction (ServiceResponse envelope).
it = T.NoiseTransport(i_send, i_recv)
_orig_enf = F.encode_noise_frames
T.encode_noise_frames = lambda data, chunk_id=424242: _orig_enf(data, chunk_id=chunk_id)
enc_frames = it.encrypt_http_request("POST", "/chat/stream", b'{"message":"hi"}',
                                     service="daemon",
                                     headers=[E.Header(key="Content-Type", value="application/json")])
_fdec = F.NoiseFrameDecoder()
dec = None
sreq = None
for fr in enc_frames.frames:
    plain = r_recv.decrypt_with_ad(b"", fr)
    assembled = _fdec.decode(plain)
    if assembled is not None:
        sreq = E.decode_service_request(assembled)
        dec = E.decode_service_frame(sreq.payload)

V["handshake"] = {
    "initiator_ephemeral_priv_hex": hx(IE),
    "initiator_ephemeral_pub_hex": hx(fixed_keypair(IE).public_key_bytes),
    "initiator_static_priv_hex": hx(IS),
    "initiator_static_pub_hex": hx(fixed_keypair(IS).public_key_bytes),
    "responder_ephemeral_priv_hex": hx(RE),
    "responder_ephemeral_pub_hex": hx(fixed_keypair(RE).public_key_bytes),
    "responder_static_priv_hex": hx(RS),
    "responder_static_pub_hex": hx(fixed_keypair(RS).public_key_bytes),
    "responder_payload_hex": hx(RESP_PAYLOAD),
    "msg1_hex": hx(msg1),
    "msg2_hex": hx(msg2),
    "msg3_hex": hx(msg3),
    "payload_seen_by_initiator_hex": hx(payload_seen),
    "initiator_handshake_hash_hex": hx(INIT_HASH),
    "responder_handshake_hash_hex": hx(RESP_HASH),
    "remote_static_seen_hex": hx(REMOTE_STATIC),
    "transport_stream_id": enc_frames.stream_id,
    "transport_chunk_id": "424242",
    "transport_frames_hex": [hx(f) for f in enc_frames.frames],
    "decrypted_kind": dec.kind,
    "decrypted_stream_id": dec.stream_id,
    "decrypted_service": int(sreq.service),
    "decrypted_verb": dec.value.verb,
    "decrypted_path": dec.value.path,
    "decrypted_body_hex": hx(dec.value.body),
    "decrypted_end_body": dec.value.end_body,
    "decrypted_headers": [[h.key, h.value] for h in dec.value.headers],
}
N._generate_x25519_key_pair = orig_gen

print(json.dumps(V, indent=1))
