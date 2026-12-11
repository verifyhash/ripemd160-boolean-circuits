#!/usr/bin/env python3
"""
Exhaustive Algebraic Identity Proof Script for RIPEMD-160 Boolean Circuits.
Verifies exhaustively over all boolean truth-table assignments:
  1. All five 0-NOT {AND, XOR, XNOR} round-function decompositions f1..f5 and their
     unified late-word affine forms f_j(B, C, D) = (B & alpha_j(C,D)) ^ beta_j(C,D).
  2. Double-Boundary Distributive (P, G) Fusion identities for U + f_j(P2 ^ C2, C, D):
       P1 = (C2 & alpha) ^ ((P2 & alpha) ^ beta ^ U)
       G1 = (C2 & (U & alpha)) ^ ((P2 & (U & alpha)) ^ (U & beta))
     over all 2^6 = 64 combinations of (P2, C2, U, C, D) across all 5 round functions.
  3. 0-NOT FA1(x, y, 1) polarity identities across all 4 input polarity pairs and all (x, y) in {0,1}^2.
  4. General bit-heap polarity negation identity ~(sum_i sum_j x_{i,j} 2^i + K) mod 2^n.
"""

def prove_round_functions_and_pg_fusion():
    for rtype in range(5):
        for B in (0, 1):
            for C in (0, 1):
                for D in (0, 1):
                    # Spec f_j(B, C, D)
                    if rtype == 0:   spec = B ^ C ^ D
                    elif rtype == 1: spec = (B & C) | ((B ^ 1) & D)
                    elif rtype == 2: spec = (B | (C ^ 1)) ^ D
                    elif rtype == 3: spec = (B & D) | (C & (D ^ 1))
                    else:            spec = B ^ (C | (D ^ 1))

                    # 0-NOT minimal-AND form
                    if rtype == 0:   m_and = B ^ C ^ D
                    elif rtype == 1: m_and = D ^ (B & (C ^ D))
                    elif rtype == 2: m_and = (B & C) ^ ((C ^ D) ^ 1)
                    elif rtype == 3: m_and = C ^ (D & (B ^ C))
                    else:            m_and = B ^ ((D ^ (C & D)) ^ 1)
                    assert spec == m_and, f"0-NOT form mismatch for f{rtype+1}"

                    # Late-word affine form f = (B & alpha) ^ beta
                    if rtype == 0:   alpha, beta = 1, C ^ D
                    elif rtype == 1: alpha, beta = C ^ D, D
                    elif rtype == 2: alpha, beta = C, (C ^ D) ^ 1
                    elif rtype == 3: alpha, beta = D, C & (D ^ 1)
                    else:            alpha, beta = 1, (D ^ (C & D)) ^ 1
                    assert spec == ((B & alpha) ^ beta), f"Affine form mismatch for f{rtype+1}"

        # Exhaustive Double-Boundary Distributive (P, G) Fusion check over (P2, C2, U, C, D) in {0,1}^5
        for P2 in (0, 1):
            for C2 in (0, 1):
                B = P2 ^ C2
                for U in (0, 1):
                    for C in (0, 1):
                        for D in (0, 1):
                            if rtype == 0:   alpha, beta = 1, C ^ D
                            elif rtype == 1: alpha, beta = C ^ D, D
                            elif rtype == 2: alpha, beta = C, (C ^ D) ^ 1
                            elif rtype == 3: alpha, beta = D, C & (D ^ 1)
                            else:            alpha, beta = 1, (D ^ (C & D)) ^ 1
                            F = (B & alpha) ^ beta
                            P1_spec = U ^ F
                            G1_spec = U & F
                            P1_fused = (C2 & alpha) ^ (((P2 & alpha) ^ beta) ^ U)
                            G1_fused = (C2 & (U & alpha)) ^ ((P2 & (U & alpha)) ^ (U & beta))
                            assert P1_spec == P1_fused and G1_spec == G1_fused
    print("[PROVED] All 5 0-NOT round functions f1..f5 and Double-Boundary Distributive (P,G) Fusion identities verified exhaustively.")

def prove_fa1_polarities():
    for px in (0, 1):
        for py in (0, 1):
            for wx in (0, 1):
                for wy in (0, 1):
                    x, y = wx ^ px, wy ^ py
                    spec_sum = (x + y + 1) & 1
                    spec_car = (x + y + 1) >> 1
                    t = wx ^ wy
                    ab = wx & wy
                    if px == 0 and py == 0:
                        s, c = t ^ 1, t ^ ab
                    elif px == 1 and py == 0:
                        s, c = t, (wx ^ ab) ^ 1
                    elif px == 0 and py == 1:
                        s, c = t, (wy ^ ab) ^ 1
                    else:
                        s, c = t ^ 1, ab ^ 1
                    assert s == spec_sum and c == spec_car
    print("[PROVED] All 4 deferred-polarity 0-NOT FA1(x, y, 1) identities verified exhaustively (16/16 cases).")

def prove_bitheap_negation():
    # Exhaustive check on 4-bit modular arithmetic for 3 words + K
    M = 15
    for K in range(16):
        sum_d_wt = (3 * M) & M
        K_neg = (M - K - sum_d_wt) & M
        for a in range(16):
            for b in range(16):
                for c in range(16):
                    lhs = (a + b + c + K) & M
                    rhs = (((a ^ M) + (b ^ M) + (c ^ M) + K_neg) & M) ^ M
                    assert lhs == rhs
    print("[PROVED] General bit-heap constant-polarity negation identity verified exhaustively over Z_{2^4} (65,536/65,536 cases).")

if __name__ == "__main__":
    prove_round_functions_and_pg_fusion()
    prove_fa1_polarities()
    prove_bitheap_negation()
    print("ALL ALGEBRAIC PROOFS VERIFIED 100%.")
