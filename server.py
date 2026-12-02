#!/usr/bin/env python3
"""
AEGIS-PQ-768 Interactive Cryptographic Lab & E2EE Channel Server v3.0
FIPS 203 ML-KEM-768 (NTT Accelerated) + NIST SP 800-227 Dual-PRF + Keccak Duplex Sponge
"""

import os
import time
import uuid
import hashlib
import traceback
from typing import Dict, Any, Optional

from fastapi import FastAPI, HTTPException, UploadFile, File, Form, Request
from fastapi.responses import HTMLResponse, Response, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519, ed25519

from aegis_lattice_core import (
    MLKEM768Lattice,
    dual_prf_combiner,
    DuplexSpongeRatchet,
    nist_statistical_audit,
)

app = FastAPI(title="AEGIS-PQ-768 Visual Cryptographic Lab v3.0", version="3.0.0")
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
app.mount("/static", StaticFiles(directory=os.path.join(BASE_DIR, "static")), name="static")

LATTICE = MLKEM768Lattice()
ROOMS: Dict[str, Dict[str, Any]] = {}


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    return JSONResponse(
        status_code=500,
        content={
            "error": True,
            "stage": f"{request.method} {request.url.path}",
            "detail": str(exc),
            "trace": traceback.format_exc().splitlines()[-3:],
        },
    )


def perform_hybrid_handshake(room_code: str) -> Dict[str, Any]:
    t0 = time.perf_counter()

    # 1. Долгосрочные ключи аутентификации (Ed25519)
    alice_id_priv = ed25519.Ed25519PrivateKey.generate()
    alice_id_pub = alice_id_priv.public_key()
    bob_id_priv = ed25519.Ed25519PrivateKey.generate()
    bob_id_pub = bob_id_priv.public_key()

    # 2. Классический обмен ключами (X25519)
    alice_ec_priv = x25519.X25519PrivateKey.generate()
    alice_ec_pub = alice_ec_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    bob_ec_priv = x25519.X25519PrivateKey.generate()
    bob_ec_pub = bob_ec_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )

    # 3. Постквантовый решёточный KEM (ML-KEM-768 / FIPS 203)
    bob_pq_ek, bob_pq_sk = LATTICE.keygen()

    eph_blob = alice_ec_pub + bob_pq_ek
    sig_alice = alice_id_priv.sign(eph_blob)
    alice_id_pub.verify(sig_alice, eph_blob)

    s1_bob = bob_ec_priv.exchange(x25519.X25519PublicKey.from_public_bytes(alice_ec_pub))
    pq_ct, s2_bob, lattice_info = LATTICE.encaps(bob_pq_ek)

    transcript = hashlib.sha3_256(eph_blob + bob_ec_pub + pq_ct).digest()
    sig_bob = bob_id_priv.sign(transcript)
    bob_id_pub.verify(sig_bob, transcript)

    s1_alice = alice_ec_priv.exchange(x25519.X25519PublicKey.from_public_bytes(bob_ec_pub))
    s2_alice = LATTICE.decaps(bob_pq_sk, pq_ct)

    if s1_alice != s1_bob or s2_alice != s2_bob:
        raise RuntimeError("KEM shared secret mismatch between Alice and Bob")

    # 4. Гибридный комбинатор Dual-PRF (NIST SP 800-227)
    k_root = dual_prf_combiner(s1_alice, s2_alice, transcript)

    alice_ratchet = DuplexSpongeRatchet(k_root, f"Alice-{room_code}")
    bob_ratchet = DuplexSpongeRatchet(k_root, f"Bob-{room_code}")

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)

    telemetry = {
        "room_code": room_code,
        "status": "ESTABLISHED",
        "latency_ms": elapsed_ms,
        "classical_s1_hex": s1_alice.hex(),
        "lattice_s2_hex": s2_alice.hex(),
        "dual_prf_root_hex": k_root.hex(),
        "transcript_hash_hex": transcript.hex(),
        "sizes": {
            "pq_public_key_bytes": len(bob_pq_ek),
            "pq_ciphertext_bytes": len(pq_ct),
            "ed25519_sig_bytes": len(sig_bob),
        },
        "lattice_math": lattice_info,
        "sponge_state_hex": bytes(alice_ratchet.send_state[:24]).hex(),
    }

    return {
        "room_code": room_code,
        "alice_ratchet": alice_ratchet,
        "bob_ratchet": bob_ratchet,
        "bob_pq_sk": bob_pq_sk,
        "s1": s1_alice,
        "s2": s2_alice,
        "telemetry": telemetry,
        "messages": [],
        "files": {},
        "trace_log": [
            {
                "time": time.strftime("%H:%M:%S"),
                "level": "OK",
                "step": "HANDSHAKE",
                "detail": f"Канал #{room_code}: X25519 + ML-KEM-768 ({lattice_info['ntt_backend']}) завершён за {elapsed_ms} мс.",
            }
        ],
    }


def get_room(room_code: str, force_reset: bool = False) -> Dict[str, Any]:
    clean = (room_code or "DEFAULT").strip().upper()[:24]
    if not clean:
        clean = "DEFAULT"
    if force_reset or clean not in ROOMS:
        ROOMS[clean] = perform_hybrid_handshake(clean)
    return ROOMS[clean]


def add_trace(room: Dict[str, Any], level: str, step: str, detail: str):
    room["trace_log"].append({
        "time": time.strftime("%H:%M:%S"),
        "level": level,
        "step": step,
        "detail": detail,
    })
    if len(room["trace_log"]) > 60:
        room["trace_log"] = room["trace_log"][-60:]


class RoomConnectRequest(BaseModel):
    room_code: str
    force_new_handshake: bool = False


class MessageSendRequest(BaseModel):
    room_code: str
    sender: str = "Device"
    plaintext: str


class AttackRequest(BaseModel):
    room_code: str
    attack_type: str


@app.get("/", response_class=HTMLResponse)
def index():
    with open(os.path.join(BASE_DIR, "static", "index.html"), "r", encoding="utf-8") as f:
        return f.read()


@app.post("/api/room/connect")
def connect_room(req: RoomConnectRequest):
    room = get_room(req.room_code, force_reset=req.force_new_handshake)
    if req.force_new_handshake:
        add_trace(room, "OK", "RE-KEY", f"Выполнено полное пересоздание ключей для комнаты #{room['room_code']}.")
    return {
        "telemetry": room["telemetry"],
        "sponge_current_hex": bytes(room["alice_ratchet"].send_state[:24]).hex(),
        "epoch": room["alice_ratchet"].epoch,
        "msg_index": room["alice_ratchet"].send_counter,
    }


@app.get("/api/room/sync")
def sync_room(room_code: str):
    room = get_room(room_code, force_reset=False)
    files_list = []
    for fid, f in room["files"].items():
        if f["completed"]:
            files_list.append({
                "file_id": fid,
                "filename": f["filename"],
                "total_size": f["total_size"],
                "total_chunks": f["total_chunks"],
                "sender": f["sender"],
                "sha3_256": f["sha3_256"],
                "tampered": f["tampered"],
                "created_at": f["created_at"],
                "first_chunk_ct": f["chunks"][0]["ciphertext_hex"][:48] if 0 in f["chunks"] else "",
            })
    return {
        "room_code": room["room_code"],
        "epoch": room["alice_ratchet"].epoch,
        "msg_index": room["alice_ratchet"].send_counter,
        "sponge_current_hex": bytes(room["alice_ratchet"].send_state[:24]).hex(),
        "messages": room["messages"][-40:],
        "files": list(reversed(files_list)),
        "trace_log": room["trace_log"][-25:],
    }


@app.post("/api/room/clear")
def clear_room_chat(room_code: str):
    room = get_room(room_code)
    room["messages"] = []
    add_trace(room, "INFO", "CLEAR", "История сообщений в комнате очищена.")
    return {"status": "CLEARED"}


@app.post("/api/message/send")
def send_message(req: MessageSendRequest):
    if not req.plaintext.strip():
        raise HTTPException(status_code=400, detail="Пустое сообщение не может быть зашифровано.")

    t0 = time.perf_counter()
    room = get_room(req.room_code)
    alice: DuplexSpongeRatchet = room["alice_ratchet"]
    bob: DuplexSpongeRatchet = room["bob_ratchet"]

    raw_bytes = req.plaintext.encode("utf-8")
    pkt = alice.encrypt_message(raw_bytes)
    decrypted_bytes = bob.decrypt_message(pkt)
    decrypted_text = decrypted_bytes.decode("utf-8")

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)

    msg_record = {
        "id": str(uuid.uuid4())[:8],
        "sender": req.sender,
        "timestamp": time.strftime("%H:%M:%S"),
        "epoch": pkt["epoch"],
        "msg_index": pkt["msg_index"],
        "plaintext_bytes": len(raw_bytes),
        "ciphertext_bytes": len(bytes.fromhex(pkt["ciphertext_hex"])),
        "decrypted": decrypted_text,
        "ciphertext_hex": pkt["ciphertext_hex"],
        "nonce_hex": pkt["nonce_hex"],
        "state_before": pkt["state_before_prefix"],
        "state_after": pkt["sponge_state_prefix"],
        "zeroized": pkt["prev_state_zeroized"],
        "latency_ms": elapsed_ms,
    }
    room["messages"].append(msg_record)
    add_trace(
        room,
        "OK",
        f"MSG E{pkt['epoch']}:#{pkt['msg_index']}",
        f"[{req.sender}] {len(raw_bytes)} Б -> Sponge Absorb/Squeeze ({elapsed_ms} мс) -> CT {len(bytes.fromhex(pkt['ciphertext_hex']))} Б. Предыдущее состояние занулено.",
    )
    return msg_record


@app.post("/api/files/init")
def init_file_upload(payload: Dict[str, Any]):
    room_code = payload.get("room_code", "DEFAULT")
    room = get_room(room_code)
    file_id = str(uuid.uuid4())[:10]
    filename = payload.get("filename", "file.bin")
    total_size = int(payload.get("total_size", 0))
    total_chunks = int(payload.get("total_chunks", 1))
    sender = payload.get("sender", "Device")

    room["files"][file_id] = {
        "file_id": file_id,
        "filename": filename,
        "mime_type": payload.get("mime_type", "application/octet-stream"),
        "total_size": total_size,
        "total_chunks": total_chunks,
        "sender": sender,
        "chunks": {},
        "hasher": hashlib.sha3_256(),
        "sha3_256": None,
        "completed": False,
        "tampered": False,
        "created_at": time.strftime("%H:%M:%S"),
    }
    add_trace(
        room,
        "INFO",
        "FILE INIT",
        f"[{sender}] Старт передачи «{filename}» ({round(total_size/1024, 1)} КБ, {total_chunks} чанков по 64 КБ).",
    )
    return {"file_id": file_id}


@app.post("/api/files/chunk")
async def upload_file_chunk(
    room_code: str = Form(...),
    file_id: str = Form(...),
    chunk_index: int = Form(...),
    chunk: UploadFile = File(...),
):
    room = get_room(room_code)
    if file_id not in room["files"]:
        raise HTTPException(status_code=404, detail=f"Сессия файла {file_id} не найдена в комнате #{room['room_code']}.")

    t0 = time.perf_counter()
    entry = room["files"][file_id]
    raw_bytes = await chunk.read()
    entry["hasher"].update(raw_bytes)

    alice: DuplexSpongeRatchet = room["alice_ratchet"]
    pkt = alice.encrypt_message(raw_bytes)
    entry["chunks"][chunk_index] = pkt

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

    if len(entry["chunks"]) >= entry["total_chunks"]:
        entry["sha3_256"] = entry["hasher"].hexdigest()
        entry["completed"] = True
        add_trace(
            room,
            "OK",
            "FILE SEALED",
            f"Файл «{entry['filename']}» зашифрован ({entry['total_chunks']} шагов губки). SHA3-256: {entry['sha3_256'][:20]}...",
        )

    return {
        "file_id": file_id,
        "chunk_index": chunk_index,
        "epoch": pkt["epoch"],
        "msg_index": pkt["msg_index"],
        "state_before": pkt["state_before_prefix"],
        "state_after": pkt["sponge_state_prefix"],
        "ciphertext_preview": pkt["ciphertext_hex"][:40],
        "latency_ms": elapsed_ms,
        "completed": entry["completed"],
        "sha3_256": entry["sha3_256"],
    }


@app.post("/api/files/{file_id}/tamper")
def tamper_file(file_id: str, room_code: str):
    room = get_room(room_code)
    if file_id not in room["files"]:
        raise HTTPException(status_code=404, detail="Файл не найден")
    entry = room["files"][file_id]
    pkt = entry["chunks"][0]
    ct = bytearray.fromhex(pkt["ciphertext_hex"])
    ct[0] ^= 0x01
    pkt["ciphertext_hex"] = bytes(ct).hex()
    entry["tampered"] = True
    add_trace(
        room,
        "WARN",
        "MITM BITFLIP",
        f"Атака на файл «{entry['filename']}»: инвертирован 1 бит в шифротексте чанка #0!",
    )
    return {"status": "TAMPERED"}


@app.get("/api/files/{file_id}/download")
def download_file(file_id: str, room_code: str):
    room = get_room(room_code)
    if file_id not in room["files"]:
        raise HTTPException(status_code=404, detail="Файл не найден в комнате")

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
        add_trace(
            room,
            "ERR",
            "AEAD REJECT",
            f"Расшифровка «{entry['filename']}» заблокирована: тег аутентификации Sponge AEAD не совпал ({str(e)})!",
        )
        raise HTTPException(
            status_code=400,
            detail=f"SPONGE AEAD AUTH FAILURE: целостность файла нарушена! ({str(e)})",
        )

    if verify_hasher.hexdigest() != entry["sha3_256"]:
        add_trace(room, "ERR", "SHA3 MISMATCH", f"Контрольная сумма SHA3-256 файла «{entry['filename']}» не совпала!")
        raise HTTPException(status_code=400, detail="SHA3-256 MISMATCH: контрольная сумма не совпала!")

    add_trace(
        room,
        "OK",
        "FILE VERIFIED",
        f"Файл «{entry['filename']}» расшифрован по {entry['total_chunks']} чанкам. SHA3-256 подтверждён.",
    )
    return Response(
        content=bytes(out),
        media_type=entry["mime_type"],
        headers={
            "Content-Disposition": f'attachment; filename="{entry["filename"]}"',
            "X-AEGIS-SHA3-256": entry["sha3_256"],
        },
    )


@app.post("/api/attack")
def run_attack(req: AttackRequest):
    room = get_room(req.room_code)
    alice: DuplexSpongeRatchet = room["alice_ratchet"]
    bob: DuplexSpongeRatchet = room["bob_ratchet"]

    if req.attack_type == "quantum_shor":
        res = {
            "verdict": "IMMUNE",
            "attack": "Квантовый взлом X25519 (Алгоритм Шора)",
            "mechanism": "NIST SP 800-227 Dual-PRF Combiner",
            "detail": "Даже при полном компрометировании S1 (X25519), корневой ключ K_root сохраняет 128-битную квантовую стойкость за счёт ML-KEM-768 (S2).",
        }
    elif req.attack_type == "pcs_heal":
        _, new_ss, _ = LATTICE.encaps(LATTICE.keygen()[0])
        alice.ratchet_pq_epoch(new_ss)
        bob.ratchet_pq_epoch(new_ss)
        res = {
            "verdict": "HEALED",
            "attack": "Решёточное самовосстановление (Post-Compromise Security)",
            "mechanism": f"ML-KEM-768 Ephemeral Step -> Epoch {alice.epoch}",
            "detail": f"Влито новое решёточное энтропийное состояние. Состояние губки полностью обновлено (Epoch {alice.epoch}).",
            "new_epoch": alice.epoch,
        }
    elif req.attack_type == "replay":
        pkt = alice.encrypt_message(b"replay-probe")
        bob.decrypt_message(pkt)
        try:
            bob.decrypt_message(pkt)
            res = {"verdict": "FAILED", "attack": "Replay", "mechanism": "None", "detail": "Ошибка"}
        except Exception as e:
            res = {
                "verdict": "BLOCKED",
                "attack": "Повторная отправка перехваченного пакета (Replay Attack)",
                "mechanism": "Strict Monotonic Counter & Zeroized State",
                "detail": f"Боб отклонил дубликат пакета: состояние губки для данного индекса уже уничтожено ({str(e)}).",
            }
    else:
        pkt = alice.encrypt_message(b"header-integrity-probe")
        pkt["epoch"] += 99
        try:
            bob.decrypt_message(pkt)
            res = {"verdict": "FAILED", "attack": "MITM", "mechanism": "None", "detail": "Ошибка"}
        except Exception as e:
            res = {
                "verdict": "BLOCKED",
                "attack": "Подмена метаданных заголовка (MITM Tampering)",
                "mechanism": "Keccak Sponge Associated Data Binding",
                "detail": f"Подмена поля epoch привела к несовпадению тега аутентификации ({str(e)}).",
            }

    add_trace(room, "WARN", f"ATTACK: {res['verdict']}", f"{res['attack']} -> {res['detail']}")
    return res


@app.get("/api/nist-audit")
def run_nist():
    return nist_statistical_audit(16384)
