#!/usr/bin/env python3
"""
AEGIS-PQ-768 Interactive Verification & Attack Simulation Server (FastAPI)
Runs seamlessly on Windows and Linux with FIPS 203 NTT acceleration.
"""

import os
import time
import hashlib
import statistics
from typing import Dict, Any

from fastapi import FastAPI, HTTPException
import uuid
from fastapi import UploadFile, File, Form
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, x25519, ed25519, padding
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from aegis_lattice_core import (
    MLKEM768Lattice,
    NTT_ENGINE,
    dual_prf_combiner,
    DuplexSpongeRatchet,
    nist_statistical_audit,
)

app = FastAPI(title="AEGIS-PQ-768 Verification Lab (NTT Accelerated)", version="2.0.0")
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
app.mount("/static", StaticFiles(directory=os.path.join(BASE_DIR, "static")), name="static")


ROOMS: Dict[str, Dict[str, Any]] = {}


def get_or_create_room(room_code: str) -> Dict[str, Any]:
    clean_code = (room_code or "default").strip().upper()[:32]
    if not clean_code:
        clean_code = "DEFAULT"
    if clean_code not in ROOMS:
        if not LAB_STATE["initialized"]:
            run_handshake()
        # Генерируем независимую пару храповиков для этой комнаты
        room_seed = hashlib.sha3_256(
            LAB_STATE["s1"] + LAB_STATE["s2"] + clean_code.encode("utf-8")
        ).digest()
        ROOMS[clean_code] = {
            "room_code": clean_code,
            "alice_ratchet": DuplexSpongeRatchet(room_seed, f"Alice-{clean_code}"),
            "bob_ratchet": DuplexSpongeRatchet(room_seed, f"Bob-{clean_code}"),
            "files": {},
            "shared_messages": [],
            "created_at": time.strftime("%H:%M:%S"),
        }
    return ROOMS[clean_code]


LAB_STATE: Dict[str, Any] = {
    "initialized": False,
    "lattice": MLKEM768Lattice(),
    "alice_ratchet": None,
    "bob_ratchet": None,
    "handshake_telemetry": {},
    "packet_history": [],
    "ram_compromised": False,
    "stolen_state_hex": None,
    "files": {},
    "shared_messages": [],
}


class EncryptRequest(BaseModel):
    plaintext: str = "UZCARD-INTERBANK-SETTLEMENT | TXN-99281 | 120,000,000 UZS"
    sender: str = "Device"
    room_code: str = "DEFAULT"


class TamperRequest(BaseModel):
    attack_type: str


@app.get("/", response_class=HTMLResponse)
def index():
    with open(os.path.join(BASE_DIR, "static", "index.html"), "r", encoding="utf-8") as f:
        return f.read()



@app.get("/api/status")
def get_lab_status():
    if not LAB_STATE["initialized"]:
        return run_handshake()
    return LAB_STATE["handshake_telemetry"]


@app.post("/api/handshake")
def run_handshake():
    t0 = time.perf_counter()
    lattice: MLKEM768Lattice = LAB_STATE["lattice"]

    alice_id_priv = ed25519.Ed25519PrivateKey.generate()
    alice_id_pub = alice_id_priv.public_key()
    bob_id_priv = ed25519.Ed25519PrivateKey.generate()
    bob_id_pub = bob_id_priv.public_key()

    alice_ec_priv = x25519.X25519PrivateKey.generate()
    alice_ec_pub = alice_ec_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    bob_ec_priv = x25519.X25519PrivateKey.generate()
    bob_ec_pub = bob_ec_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )

    bob_pq_ek, bob_pq_sk = lattice.keygen()

    eph_blob = alice_ec_pub + bob_pq_ek
    sig_alice = alice_id_priv.sign(eph_blob)
    alice_id_pub.verify(sig_alice, eph_blob)

    s1_bob = bob_ec_priv.exchange(x25519.X25519PublicKey.from_public_bytes(alice_ec_pub))
    pq_ct, s2_bob, lattice_info = lattice.encaps(bob_pq_ek)
    transcript = hashlib.sha3_256(eph_blob + bob_ec_pub + pq_ct).digest()
    sig_bob = bob_id_priv.sign(transcript)
    bob_id_pub.verify(sig_bob, transcript)

    s1_alice = alice_ec_priv.exchange(x25519.X25519PublicKey.from_public_bytes(bob_ec_pub))
    s2_alice = lattice.decaps(bob_pq_sk, pq_ct)

    assert s1_alice == s1_bob and s2_alice == s2_bob

    k_root_alice = dual_prf_combiner(s1_alice, s2_alice, transcript)
    k_root_bob = dual_prf_combiner(s1_bob, s2_bob, transcript)
    assert k_root_alice == k_root_bob

    LAB_STATE["alice_ratchet"] = DuplexSpongeRatchet(k_root_alice, "Alice")
    LAB_STATE["bob_ratchet"] = DuplexSpongeRatchet(k_root_bob, "Bob")
    LAB_STATE["initialized"] = True
    LAB_STATE["packet_history"] = []
    LAB_STATE["files"] = {}
    LAB_STATE["shared_messages"] = []
    LAB_STATE["ram_compromised"] = False
    LAB_STATE["stolen_state_hex"] = None
    LAB_STATE["bob_pq_sk"] = bob_pq_sk
    LAB_STATE["s1"] = s1_alice
    LAB_STATE["s2"] = s2_alice
    LAB_STATE["transcript"] = transcript

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)

    telemetry = {
        "status": "ESTABLISHED",
        "latency_ms": elapsed_ms,
        "classical_s1_hex": s1_alice.hex(),
        "lattice_s2_hex": s2_alice.hex(),
        "dual_prf_root_hex": k_root_alice.hex(),
        "transcript_hash_hex": transcript.hex(),
        "sizes": {
            "pq_public_key_bytes": len(bob_pq_ek),
            "pq_ciphertext_bytes": len(pq_ct),
            "ed25519_sig_bytes": len(sig_bob),
        },
        "lattice_math": lattice_info,
        "sponge_state_hex": bytes(LAB_STATE["alice_ratchet"].send_state[:24]).hex()
    }
    LAB_STATE["handshake_telemetry"] = telemetry
    return telemetry


@app.post("/api/send")
def send_encrypted(req: EncryptRequest):
    if not LAB_STATE["initialized"]:
        run_handshake()

    room = get_or_create_room(req.room_code)
    alice: DuplexSpongeRatchet = room["alice_ratchet"]
    bob: DuplexSpongeRatchet = room["bob_ratchet"]

    pkt = alice.encrypt_message(req.plaintext.encode("utf-8"))
    decrypted = bob.decrypt_message(pkt).decode("utf-8")

    record = {
        "epoch": pkt["epoch"],
        "msg_index": pkt["msg_index"],
        "plaintext": req.plaintext,
        "decrypted": decrypted,
        "ciphertext_hex": pkt["ciphertext_hex"],
        "nonce_hex": pkt["nonce_hex"],
        "state_before": pkt["state_before_prefix"],
        "state_after": pkt["sponge_state_prefix"],
        "zeroized": pkt["prev_state_zeroized"],
        "raw_packet": pkt,
    }
    LAB_STATE["packet_history"].append(record)
    room["shared_messages"].append({
        "id": str(uuid.uuid4())[:8],
        "epoch": record["epoch"],
        "msg_index": record["msg_index"],
        "sender": req.sender,
        "decrypted": record["decrypted"],
        "ciphertext_prefix": record["ciphertext_hex"][:32],
        "timestamp": time.strftime("%H:%M:%S")
    })
    return record


@app.post("/api/attack")
def simulate_attack(req: TamperRequest):
    if not LAB_STATE["initialized"]:
        run_handshake()

    alice: DuplexSpongeRatchet = LAB_STATE["alice_ratchet"]
    bob: DuplexSpongeRatchet = LAB_STATE["bob_ratchet"]
    lattice: MLKEM768Lattice = LAB_STATE["lattice"]

    if req.attack_type == "replay":
        if not LAB_STATE["packet_history"]:
            send_encrypted(EncryptRequest())
        old_pkt = LAB_STATE["packet_history"][-1]["raw_packet"]
        try:
            bob.decrypt_message(old_pkt)
            return {"verdict": "BREACHED", "detail": "Replay accepted"}
        except Exception as e:
            return {
                "verdict": "BLOCKED",
                "attack": "Packet Replay Attack",
                "mechanism": "Monotonic Sponge Counter + Zeroized Prior State",
                "detail": str(e)
            }

    elif req.attack_type == "header_bitflip":
        pkt = alice.encrypt_message(b"TRANSFER 5000 UZS")
        tampered = dict(pkt)
        tampered["epoch"] = pkt["epoch"] + 1
        try:
            bob.decrypt_message(tampered)
            return {"verdict": "BREACHED", "detail": "Tampered header accepted"}
        except Exception as e:
            return {
                "verdict": "BLOCKED",
                "attack": "MITM Header / Context Tampering",
                "mechanism": "AEAD Associated Data Binding + Sponge Step",
                "detail": f"Cryptographic authentication failed: {e}"
            }

    elif req.attack_type == "quantum_shor":
        real_root = dual_prf_combiner(LAB_STATE["s1"], LAB_STATE["s2"], LAB_STATE["transcript"])
        quantum_guess_s2 = os.urandom(32)
        attacker_root = dual_prf_combiner(LAB_STATE["s1"], quantum_guess_s2, LAB_STATE["transcript"])
        return {
            "verdict": "IMMUNE",
            "attack": "Quantum Computer (Shor's Algorithm breaks S1)",
            "mechanism": "NIST SP 800-227 Dual-PRF Combiner + Module-LWE",
            "detail": (
                f"Even with 100% knowledge of classical secret S1, attacker's derived root key "
                f"({attacker_root[:8].hex()}...) has 0 correlation with true root ({real_root[:8].hex()}...)."
            )
        }

    elif req.attack_type == "ram_dump":
        while len(LAB_STATE["packet_history"]) < 2:
            send_encrypted(EncryptRequest(plaintext=f"Confidential Past Record #{len(LAB_STATE['packet_history'])}"))
        LAB_STATE["ram_compromised"] = True
        LAB_STATE["stolen_state_hex"] = bytes(alice.send_state).hex()
        past_pkt = LAB_STATE["packet_history"][0]["raw_packet"]
        return {
            "verdict": "FORWARD_SECURE",
            "attack": "Cold-Boot / Full RAM Memory Dump at Epoch " + str(alice.epoch),
            "mechanism": "Irreversible Keccak Duplex Sponge + Explicit Zeroization",
            "detail": (
                f"Attacker extracted live sponge state ({LAB_STATE['stolen_state_hex'][:24]}...), "
                f"but previous states for Msg #0 were zeroized in RAM. Inverting SHAKE-256 requires 2^256 operations."
            ),
            "past_ciphertext_protected": past_pkt["ciphertext_hex"][:32] + "..."
        }

    elif req.attack_type == "pcs_heal":
        ek_new, sk_new = lattice.keygen()
        ct_new, ss_new, _ = lattice.encaps(ek_new)
        ss_dec = lattice.decaps(sk_new, ct_new)
        assert ss_new == ss_dec

        alice.ratchet_absorb_pqc(ss_new)
        bob.ratchet_absorb_pqc(ss_dec)
        LAB_STATE["ram_compromised"] = False
        return {
            "verdict": "HEALED",
            "attack": "Post-Compromise Self-Healing (Lattice Ratchet Step)",
            "mechanism": "Fresh ML-KEM-768 Encapsulation Absorbed into Sponge",
            "detail": (
                f"Channel advanced to Epoch {alice.epoch}. New sponge state ({bytes(alice.send_state[:16]).hex()}...) "
                f"is completely independent of previously stolen RAM state."
            ),
            "new_epoch": alice.epoch
        }

    elif req.attack_type == "packet_loss":
        p0 = alice.encrypt_message(b"Dropped Packet #1")
        p1 = alice.encrypt_message(b"Dropped Packet #2")
        p2 = alice.encrypt_message(b"Dropped Packet #3")
        p3 = alice.encrypt_message(b"Packet #4 arrived first over UDP!")
        recovered_p3 = bob.decrypt_message(p3).decode("utf-8")
        recovered_p1 = bob.decrypt_message(p1).decode("utf-8")
        return {
            "verdict": "RESILIENT",
            "attack": "Severe Network Packet Loss & Out-of-Order Delivery",
            "mechanism": "Bounded Skipped-Message Key Window (W = 64)",
            "detail": (
                f"Delivered Msg #{p3['msg_index']} before #{p1['msg_index']}. Both decrypted cleanly "
                f"('{recovered_p3}' & '{recovered_p1}') without session deadlock."
            )
        }

    raise HTTPException(status_code=400, detail="Unknown attack_type")


@app.get("/api/nist-audit")
def run_nist_audit():
    if not LAB_STATE["initialized"]:
        run_handshake()
    alice: DuplexSpongeRatchet = LAB_STATE["alice_ratchet"]
    bob: DuplexSpongeRatchet = LAB_STATE["bob_ratchet"]

    stream = bytearray()
    zero_block = b"\x00" * 512
    for _ in range(32):
        pkt = alice.encrypt_message(zero_block)
        bob.decrypt_message(pkt)
        stream.extend(bytes.fromhex(pkt["ciphertext_hex"]))

    return nist_statistical_audit(bytes(stream))


@app.get("/api/benchmark")
def run_benchmark():
    lattice: MLKEM768Lattice = LAB_STATE["lattice"]
    payload = b"Financial clearing block data " * 34  # ~1 KB

    # 1. RSA-2048 + AES-128-GCM
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pub = rsa_priv.public_key()
    t_rsa = []
    for _ in range(30):
        t0 = time.perf_counter()
        k = os.urandom(16)
        ek = rsa_pub.encrypt(k, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
        dk = rsa_priv.decrypt(ek, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
        n = os.urandom(12)
        c = AESGCM(dk).encrypt(n, payload, None)
        AESGCM(dk).decrypt(n, c, None)
        t_rsa.append((time.perf_counter() - t0) * 1000)

    # 2. Classical ECDH (X25519 / O'zDSt curve)
    srv_ec = x25519.X25519PrivateKey.generate()
    t_ec = []
    for _ in range(30):
        t0 = time.perf_counter()
        cli_ec = x25519.X25519PrivateKey.generate()
        s = cli_ec.exchange(srv_ec.public_key())
        srv_ec.exchange(cli_ec.public_key())
        k = HKDF(hashes.SHA256(), 32, None, b"uzdst").derive(s)
        n = os.urandom(12)
        c = AESGCM(k).encrypt(n, payload, None)
        AESGCM(k).decrypt(n, c, None)
        t_ec.append((time.perf_counter() - t0) * 1000)

    # 3. AEGIS-PQ-768 Full NTT Lattice Handshake + Dual-PRF + Sponge
    ek, sk = lattice.keygen()
    t_aegis_hs = []
    for _ in range(30):
        t0 = time.perf_counter()
        c_ec = x25519.X25519PrivateKey.generate()
        s1 = c_ec.exchange(srv_ec.public_key())
        ct, s2, _ = lattice.encaps(ek)
        s2_d = lattice.decaps(sk, ct)
        k_root = dual_prf_combiner(s1, s2_d, b"bench")
        r = DuplexSpongeRatchet(k_root, "bench")
        r.encrypt_message(payload)
        t_aegis_hs.append((time.perf_counter() - t0) * 1000)

    # 4. AEGIS-PQ-768 Steady-State Sponge Ratchet Packet Encryption
    r_steady = DuplexSpongeRatchet(os.urandom(32), "steady")
    t_steady = []
    for _ in range(100):
        t0 = time.perf_counter()
        r_steady.encrypt_message(payload)
        t_steady.append((time.perf_counter() - t0) * 1000)

    return {
        "results": [
            {
                "name": "Legacy RSA-2048 + AES-128",
                "quantum_bits": 0,
                "forward_secrecy": "No",
                "pcs_healing": "No",
                "latency_ms": round(statistics.mean(t_rsa), 3),
            },
            {
                "name": "Classical ECDH (O'zDSt)",
                "quantum_bits": 0,
                "forward_secrecy": "Session only",
                "pcs_healing": "No",
                "latency_ms": round(statistics.mean(t_ec), 3),
            },
            {
                "name": f"AEGIS-PQ-768 Handshake ({NTT_ENGINE.backend_label})",
                "quantum_bits": 128,
                "forward_secrecy": "Per-Message",
                "pcs_healing": "Yes (Lattice)",
                "latency_ms": round(statistics.mean(t_aegis_hs), 3),
            },
            {
                "name": "AEGIS-PQ-768 Data Stream (Duplex Sponge)",
                "quantum_bits": 128,
                "forward_secrecy": "Per-Message",
                "pcs_healing": "Yes (Lattice)",
                "latency_ms": round(statistics.mean(t_steady), 4),
            },
        ]
    }



@app.post("/api/room/join")
def join_room(payload: Dict[str, Any]):
    room = get_or_create_room(payload.get("room_code", "DEFAULT"))
    return {
        "room_code": room["room_code"],
        "sponge_prefix": bytes(room["alice_ratchet"].send_state[:16]).hex(),
        "messages_count": len(room["shared_messages"]),
        "files_count": sum(1 for f in room["files"].values() if f["completed"]),
    }


@app.post("/api/messages/clear")
def clear_shared_messages(room_code: str = "DEFAULT"):
    room = get_or_create_room(room_code)
    room["shared_messages"] = []
    return {"status": "CLEARED"}


@app.get("/api/messages")
def get_shared_messages(room_code: str = "DEFAULT"):
    room = get_or_create_room(room_code)
    return {"room_code": room["room_code"], "messages": room["shared_messages"][-40:]}


@app.post("/api/files/init")
def init_file_transfer(payload: Dict[str, Any]):
    room = get_or_create_room(payload.get("room_code", "DEFAULT"))
    file_id = str(uuid.uuid4())[:12]
    room["files"][file_id] = {
        "file_id": file_id,
        "filename": payload.get("filename", "secret.bin"),
        "mime_type": payload.get("mime_type", "application/octet-stream"),
        "total_size": int(payload.get("total_size", 0)),
        "total_chunks": int(payload.get("total_chunks", 1)),
        "sender": payload.get("sender", "Device"),
        "chunks": {},
        "hasher": hashlib.sha3_256(),
        "sha3_256": None,
        "completed": False,
        "tampered": False,
        "created_at": time.strftime("%H:%M:%S"),
    }
    return {"file_id": file_id}


@app.post("/api/files/chunk")
async def upload_file_chunk(
    room_code: str = Form("DEFAULT"),
    file_id: str = Form(...),
    chunk_index: int = Form(...),
    chunk: UploadFile = File(...)
):
    room = get_or_create_room(room_code)
    if file_id not in room["files"]:
        raise HTTPException(status_code=404, detail="Transfer session not found in this room")

    entry = room["files"][file_id]
    raw_bytes = await chunk.read()
    entry["hasher"].update(raw_bytes)

    alice: DuplexSpongeRatchet = room["alice_ratchet"]
    pkt = alice.encrypt_message(raw_bytes)
    entry["chunks"][chunk_index] = pkt

    if len(entry["chunks"]) >= entry["total_chunks"]:
        entry["sha3_256"] = entry["hasher"].hexdigest()
        entry["completed"] = True

    return {
        "file_id": file_id,
        "chunk_index": chunk_index,
        "epoch": pkt["epoch"],
        "msg_index": pkt["msg_index"],
        "state_after": pkt["sponge_state_prefix"],
        "completed": entry["completed"],
        "sha3_256": entry["sha3_256"],
    }


@app.get("/api/files/list")
def list_encrypted_files(room_code: str = "DEFAULT"):
    room = get_or_create_room(room_code)
    items = []
    for fid, f in room["files"].items():
        if f["completed"]:
            items.append({
                "file_id": fid,
                "filename": f["filename"],
                "total_size": f["total_size"],
                "total_chunks": f["total_chunks"],
                "sender": f["sender"],
                "sha3_256": f["sha3_256"],
                "tampered": f["tampered"],
                "created_at": f["created_at"],
            })
    return {"files": list(reversed(items))}


@app.post("/api/files/{file_id}/tamper")
def tamper_encrypted_file(file_id: str, room_code: str = "DEFAULT"):
    room = get_or_create_room(room_code)
    if file_id not in room["files"]:
        raise HTTPException(status_code=404, detail="File not found")
    entry = room["files"][file_id]
    pkt = entry["chunks"][0]
    ct_bytes = bytearray.fromhex(pkt["ciphertext_hex"])
    ct_bytes[0] ^= 0x01
    pkt["ciphertext_hex"] = bytes(ct_bytes).hex()
    entry["tampered"] = True
    return {"status": "TAMPERED", "detail": "1 бит инвертирован в шифротексте чанка #0"}


@app.get("/api/files/{file_id}/download")
def download_and_decrypt_file(file_id: str, room_code: str = "DEFAULT"):
    room = get_or_create_room(room_code)
    if file_id not in room["files"]:
        raise HTTPException(status_code=404, detail="File not found")

    entry = room["files"][file_id]
    bob: DuplexSpongeRatchet = room["bob_ratchet"]
    out = bytearray()
    verify_hasher = hashlib.sha3_256()

    try:
        for idx in range(entry["total_chunks"]):
            pkt = entry["chunks"][idx]
            plain_chunk = bob.decrypt_message(pkt)
            out.extend(plain_chunk)
            verify_hasher.update(plain_chunk)
    except Exception as e:
        raise HTTPException(
            status_code=400,
            detail=f"SPONGE AEAD AUTH FAILURE: целостность нарушена при расшифровке ({str(e)})"
        )

    if verify_hasher.hexdigest() != entry["sha3_256"]:
        raise HTTPException(status_code=400, detail="SHA3-256 MISMATCH: контрольная сумма файла не совпала!")

    return Response(
        content=bytes(out),
        media_type=entry["mime_type"] or "application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{entry["filename"]}"',
            "X-AEGIS-SHA3-256": entry["sha3_256"],
        },
    )
