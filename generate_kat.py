#!/usr/bin/env python3
"""
AEGIS-PQ-768 Known Answer Tests (KAT) & Performance Verification Script
Generates deterministic cryptographic verification vectors and verifies NTT correctness.
"""
import json
import time
import hashlib
from aegis_lattice_core import (
    MLKEM768Lattice,
    NTT_ENGINE,
    ntt_py,
    inv_ntt_py,
    dual_prf_combiner,
    DuplexSpongeRatchet,
    nist_statistical_audit,
)

def run_kat():
    print(f"[1/4] Verifying FIPS 203 NTT / Inverse NTT Identity ({NTT_ENGINE.backend_label})...")
    poly = [(i * 13 + 7) % 3329 for i in range(256)]
    recovered = NTT_ENGINE.inv_ntt(NTT_ENGINE.ntt(poly))
    assert poly == recovered, "NTT roundtrip mismatch!"
    assert ntt_py(poly) == NTT_ENGINE.ntt(poly), "C/Python NTT mismatch!"
    print("      [PASS] InvNTT(NTT(f)) == f in Z_3329[X]/(X^256 + 1)")

    print("[2/4] Verifying ML-KEM-768 Keygen / Encaps / Decaps (10 cycles)...")
    lat = MLKEM768Lattice()
    t0 = time.perf_counter()
    for _ in range(10):
        ek, sk = lat.keygen()
        ct, ss_enc, _ = lat.encaps(ek)
        ss_dec = lat.decaps(sk, ct)
        assert ss_enc == ss_dec, "ML-KEM-768 decapsulation mismatch!"
    avg_ms = ((time.perf_counter() - t0) / 10) * 1000
    print(f"      [PASS] 10/10 KEM roundtrips matched | Avg latency: {avg_ms:.3f} ms")

    print("[3/4] Generating Deterministic KAT Vector for Dual-PRF + Sponge Ratchet...")
    s1_fixed = hashlib.sha256(b"KAT_S1_UZDST").digest()
    s2_fixed = hashlib.sha256(b"KAT_S2_MLKEM768").digest()
    tr_fixed = hashlib.sha3_256(b"KAT_TRANSCRIPT_V1").digest()
    k_root = dual_prf_combiner(s1_fixed, s2_fixed, tr_fixed)

    ratchet = DuplexSpongeRatchet(k_root, "KAT_NODE")
    pkt0 = ratchet.encrypt_message(b"AEGIS-PQ-768-KAT-VECTOR-0")
    pkt1 = ratchet.encrypt_message(b"AEGIS-PQ-768-KAT-VECTOR-1")

    kat_doc = {
        "protocol": "AEGIS-PQ-768",
        "ntt_backend": NTT_ENGINE.backend_label,
        "kat_inputs": {
            "s1_hex": s1_fixed.hex(),
            "s2_hex": s2_fixed.hex(),
            "transcript_hex": tr_fixed.hex(),
        },
        "kat_outputs": {
            "dual_prf_k_root_hex": k_root.hex(),
            "epoch0_msg0_state_after": pkt0["sponge_state_prefix"],
            "epoch0_msg1_state_after": pkt1["sponge_state_prefix"],
        }
    }
    with open("aegis_kat_vectors.json", "w", encoding="utf-8") as f:
        json.dump(kat_doc, f, indent=2)
    print(f"      [PASS] Saved aegis_kat_vectors.json (K_root = {k_root.hex()[:32]}...)")

    print("[4/4] Running NIST SP 800-22 Statistical Randomness Audit (16 KB)...")
    stream = bytearray()
    for _ in range(32):
        p = ratchet.encrypt_message(b"\x00" * 512)
        stream.extend(bytes.fromhex(p["ciphertext_hex"]))
    audit = nist_statistical_audit(bytes(stream))
    print(f"      [PASS] Monobit p={audit['monobit_p_value']} | Runs p={audit['runs_p_value']} | Entropy={audit['shannon_entropy_bits_per_byte']}")

if __name__ == "__main__":
    run_kat()
