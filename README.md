# RIPEMD-160 Boolean Circuits (0 NOT Gates): 94,789 Gates (22,288 ANDs) and AND-Depth 882

Six verified straight-line Boolean circuits strictly over the 2-input gate basis `{AND, XOR, XNOR}` (**zero `NOT` gates, zero dead gates**) implementing the **ISO/IEC 10118-3 RIPEMD-160 compression function** (both fixed-IV 512-input `RIPEMD160-Input512` and variable-IV 672-input `RIPEMD160-IV160+Input512`).

> **Scope & Prior-Art Context:** RIPEMD-160 (Dobbertin–Bosselaers–Preneel 1996; ISO/IEC 10118-3; used in Bitcoin `HASH160 = RIPEMD-160(SHA-256(x))`) is not included in the NIST `usnistgov/Circuits` repository (`data/slp/sha/` currently contains only SHA-256) or the standard Bristol Fashion MPC Circuit Archive (`homes.esat.kuleuven.be/~nsmart/MPC/`). This release establishes a verified, zero-`NOT` Pareto suite for RIPEMD-160 spanning minimum-AND/gate, balanced Brent–Kung, and minimum-depth Sklansky operating points, accompanied by exhaustive algebraic proofs in `prove_ripemd160_algebra.py`.

## Headline Results

| Circuit / Reference | Inputs | Outputs | Total Gates | AND | XOR | XNOR | NOT | Gate Depth | AND-Depth | Notes |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| *Arithmetic reference: textbook 31-AND ripple adders (variable IV)* | 672 | 160 | — | 23,254 | — | — | — | — | — | `128×32 (f2..f5) + 32×62 + 128×93 + 160×31 + 10×31` (exact 2-operand 31-AND ripple arithmetic reference; not a published netlist) |
| **`ripemd160_input512_min_gate`** *(this release)* | 512 | 160 | **94,789** | **22,288** | 53,498 | 19,003 | **0** | **5,905** | **1,838** | Smallest fixed-IV gate & AND count (`-966` ANDs vs variable-IV ripple reference; exact column-DP bit-heap + constant-IV & Round-79 fusion) |
| **`ripemd160_input512_balanced_bk`** *(this release)* | 512 | 160 | **160,767** | **66,274** | 81,664 | 12,829 | **0** | **2,142** | **1,181** | Fixed-IV Brent–Kung + Double-Boundary Distributive `(P,G)` Fusion (`2.76x` lower GD vs `min_gate`) |
| **`ripemd160_input512_min_ad`** *(this release)* | 512 | 160 | **183,884** | **81,616** | 89,341 | 12,927 | **0** | **1,781** | **882** | Lowest fixed-IV depth (`11.03` AD/round, `22.26` GD/round across 80 double-addition rounds + feed-forward; `3.32x` shallower GD) |
| **`ripemd160_iv160_input512_min_gate`** *(this release)* | 672 | 160 | **97,586** | **22,641** | 56,801 | 18,144 | **0** | **6,026** | **1,840** | Smallest variable-IV gate & AND count (`-613` ANDs vs 31-AND ripple reference) |
| **`ripemd160_iv160_input512_balanced_bk`** *(this release)* | 672 | 160 | **163,590** | **67,712** | 83,402 | 12,476 | **0** | **2,148** | **1,182** | Variable-IV Brent–Kung + Double-Boundary Distributive `(P,G)` Fusion |
| **`ripemd160_iv160_input512_min_ad`** *(this release)* | 672 | 160 | **186,670** | **83,097** | 91,003 | 12,570 | **0** | **1,787** | **883** | Lowest variable-IV depth (`GD = 1,787`, `AD = 883`) |

All counts above are computed programmatically from `circuits/index.json` and independently verified by `verify_ripemd160_circuits.py`. No claim of proven global lower-bound optimality is made; all comparisons describe trade-offs among the circuits in this release and the exact arithmetic reference.

## Algebraic Techniques (Exhaustively Proved in `prove_ripemd160_algebra.py`)

1. **Unified 0-`NOT` Late-Word Affine Decomposition of $f_1 \dots f_5$:** Every RIPEMD-160 round function admits an exact `{AND, XOR, XNOR}` form with 0 `NOT` gates and late-word affine factorization $f_j(B, C, D) = (B \land \alpha_j(C, D)) \oplus \beta_j(C, D)$ where both $\alpha_j, \beta_j$ depend solely on early words $(C, D)$:
   - $f_1(B, C, D) = B \oplus (C \oplus D)$ (`0` AND/bit; purely linear in $B$),
   - $f_2(B, C, D) = (B \land (C \oplus D)) \oplus D$ (`1` AND/bit),
   - $f_3(B, C, D) = (B \land C) \oplus \operatorname{XNOR}(C, D)$ (`1` AND/bit, `0 NOT`),
   - $f_4(B, C, D) = (B \land D) \oplus (C \land \neg D)$ (`1` AND/bit in min-AND form $C \oplus (D \land (B \oplus C))$),
   - $f_5(B, C, D) = B \oplus \operatorname{XNOR}(D, C \land D)$ (`1` AND/bit off-critical-path; **0 critical-path ANDs in $B$**!).
   Thus 40% of all 160 half-rounds (32 of 80 rounds on each parallel line) incur zero Boolean-function AND-depth on the critical path.
2. **Exact Column-DP Bit-Heap Compression (`min_gate`):** Compresses every 3-operand + constant round sum $A + f_j + X_{r_j} + K_j$ and feed-forward sum via exact column dynamic programming over `HA1(w, 1)` (0 AND, deferred polarity), 2/3-gate `FA1`, 5-gate 1-AND `FA`, and automatic bit-heap polarity negation $\neg(\sum w + K) \equiv \sum (\neg w) + K_{\text{neg}} \pmod{2^{32}}$ (aligned with Boyar–Peralta 2005 and Rosenbaum ePrint 2026/3158), plus compile-time constant propagation across fixed-IV rounds `0..3`.
3. **Double-Boundary Distributive `(P, G)` Fusion (`balanced_bk`, `min_ad`):** Precomputes $U_j = A_j + X_{r_j} + K_j$ off the critical path (using compact bit-heaps for $j \ge 5$ where $A_j$ has 4 rounds of slack, saving `~17,000+` gates and `~16,000+` ANDs at no depth penalty) and distributes both $f_j(B, C, D)$ and the prior round's carry-sum split $B = P^{(2)} \oplus C^{(2)}$ directly into the next round's prefix `(P, G)` layer:
   $$P^{(1)}_i = (C^{(2)}_i \land \alpha_i) \oplus \big((P^{(2)}_i \land \alpha_i) \oplus \beta_i \oplus U_i\big), \qquad G^{(1)}_i = \big(C^{(2)}_i \land (U_i \land \alpha_i)\big) \oplus \big((P^{(2)}_i \land (U_i \land \alpha_i)) \oplus (U_i \land \beta_i)\big).$$
   This collapses two sequential AND levels ($f_j$ followed by $U_j \land f_j$) into one (`-48` AD) and removes the final sum XOR from every round's critical path (`-1` GD/round).
4. **Round-79 Associative Feed-Forward Fusion:** Rewrites the two critical feed-forward outputs $h_3^{\text{out}} = \operatorname{rol}_{s'_{79}}(S'_{79}) + (h_4 + A_{80} + E'_{79})$ and $h_4^{\text{out}} = \operatorname{rol}_{s_{79}}(S_{79}) + (h_0 + E_{79} + C'_{80})$, removing the entire feed-forward addition stage from the critical path (`0` feed-forward AD/GD overhead).

## Bit-Ordering & I/O Convention

- **Word & bit order:** Little-endian 32-bit words (matching ISO/IEC 10118-3 and OpenSSL/hashlib), LSB-first within each 32-bit word (bit 0 of word $w$ is wire `32*w + 1`, bit 31 is `32*w + 32`).
- **Fixed-IV (`512` inputs):** `x1..x512` = 16 little-endian 32-bit message words `X[0..15]`; `y1..y160` = 5 little-endian 32-bit digest words `H[0..4]`.
- **Variable-IV (`672` inputs):** `x1..x160` = input chaining words `IV[0..4]`, `x161..x672` = `X[0..15]`; `y1..y160` = `H[0..4]`.

## Independent Verification & Algebraic Proofs

```bash
# 1. Verify SHA-256 integrity of every file
sha256sum -c SHA256SUMS

# 2. Verify exhaustive algebraic proofs of f1..f5, Distributive (P,G) Fusion, FA1, and bit-heap negation
python3 prove_ripemd160_algebra.py

# 3. Verify all 6 circuits (0 NOT, 0 dead, exact counts/depths, ISO/IEC 10118-3 single- & 2-block KATs, 256 vectors + last-gate mutation control)
python3 verify_ripemd160_circuits.py
```

## References

- H. Dobbertin, A. Bosselaers, and B. Preneel (1996), *RIPEMD-160: A Strengthened Version of RIPEMD*, FSE 1996, LNCS 1039, pp. 71–82.
- ISO/IEC 10118-3, *IT Security techniques — Hash-functions — Part 3: Dedicated hash-functions* (RIPEMD-160).
- J. Boyar and R. Peralta (2005), *The Exact Multiplicative Complexity of the Hamming Weight Function*, IACR ePrint 2005/402.
- I. Rosenbaum (2026), *Exact multiplicative complexity of multi-operand addition and bit heaps*, IACR ePrint 2026/3158.
- J. Sklansky (1960), *Conditional-Sum Addition Logic*, IRE Trans. Electron. Comput.; R. P. Brent and H. T. Kung (1982), *A Regular Layout for Parallel Adders*, IEEE Trans. Comput.

## License

MIT License — see `LICENSE`.
