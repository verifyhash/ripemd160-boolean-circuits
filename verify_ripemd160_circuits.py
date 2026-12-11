#!/usr/bin/env python3
"""
Standalone Zero-Dependency Verifier for ISO/IEC 10118-3 RIPEMD-160 Compression Boolean Circuits.
Checks:
  1. Strict {AND, XOR, XNOR} basis (0 NOT gates), single-assignment, no undefined wires, 0 dead gates.
  2. Exact G, AND, XOR, XNOR, GD, AD counts matching circuits/index.json and filename encodings.
  3. Exact functional equivalence against independent ISO/IEC 10118-3 RIPEMD-160 reference on:
     - Official Dobbertin-Bosselaers-Preneel (1996) / ISO/IEC 10118-3 single-block KATs
       ("", "a", "abc", "message digest", "abcdefghijklmnopqrstuvwxyz"),
     - Official 2-block KAT ("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") chained
       through the variable-IV circuits,
     - All-zero and all-one blocks,
     - 256-vector bitsliced test batch (incl. random IVs for variable-IV circuits).
  4. Last-gate mutation control: flipping the final gate's op MUST fail verification.
"""
import os, json, re, random, struct, hashlib

IV = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
RL = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
]
RR = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
]
SL = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
]
SR = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
]
KL = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
KR = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]
M32 = 0xFFFFFFFF

OFFICIAL_KATS = [
    (b"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
    (b"a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
    (b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
    (b"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
    (b"abcdefghijklmnopqrstuvwxyz", "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"),
    (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "12a053384a9c0c88e405a06c27dcf49ada62eb2b"),
]

def rol32(x, s):
    return ((x << s) | (x >> (32 - s))) & M32

def ref_f(j, x, y, z):
    if j < 16:   return x ^ y ^ z
    elif j < 32: return (x & y) | ((~x & M32) & z)
    elif j < 48: return (x | (~y & M32)) ^ z
    elif j < 64: return (x & z) | (y & (~z & M32))
    else:        return x ^ (y | (~z & M32))

def ref_compress(iv_words, block_bytes: bytes):
    X = list(struct.unpack("<16I", block_bytes))
    al, bl, cl, dl, el = iv_words
    ar, br, cr, dr, er = iv_words
    for j in range(80):
        t = (rol32((al + ref_f(j, bl, cl, dl) + X[RL[j]] + KL[j // 16]) & M32, SL[j]) + el) & M32
        al, el, dl, cl, bl = el, dl, rol32(cl, 10), bl, t
        t = (rol32((ar + ref_f(79 - j, br, cr, dr) + X[RR[j]] + KR[j // 16]) & M32, SR[j]) + er) & M32
        ar, er, dr, cr, br = er, dr, rol32(cr, 10), br, t
    return [
        (iv_words[1] + cl + dr) & M32,
        (iv_words[2] + dl + er) & M32,
        (iv_words[3] + el + ar) & M32,
        (iv_words[4] + al + br) & M32,
        (iv_words[0] + bl + cr) & M32,
    ]

def pad_msg(msg: bytes) -> bytes:
    ml = len(msg) * 8
    p = msg + b"\x80"
    while len(p) % 64 != 56:
        p += b"\x00"
    return p + struct.pack("<Q", ml)

def parse_and_audit(path: str, n_in: int, n_out: int):
    gates = []
    in_slp = False
    for line in open(path):
        s = line.strip()
        if s == "begin SLP": in_slp = True; continue
        if s == "end SLP": in_slp = False; continue
        if in_slp and s and not s.startswith("#"):
            toks = s.split()
            if len(toks) != 4:
                raise ValueError(f"Malformed gate: {s}")
            op, dst, a, b = toks
            if op not in ("AND", "XOR", "XNOR"):
                raise ValueError(f"Disallowed op {op}")
            gates.append((op, dst, a, b))

    defined = {f"x{i}" for i in range(1, n_in + 1)}
    gd = {w: 0 for w in defined}
    ad = {w: 0 for w in defined}
    counts = {"AND": 0, "XOR": 0, "XNOR": 0}
    for op, dst, a, b in gates:
        if dst in defined:
            raise ValueError(f"Duplicate assignment: {dst}")
        if a not in defined or b not in defined:
            raise ValueError(f"Undefined wire in {op} {dst} {a} {b}")
        defined.add(dst)
        counts[op] += 1
        gd[dst] = max(gd[a], gd[b]) + 1
        ad[dst] = max(ad[a], ad[b]) + (1 if op == "AND" else 0)

    outs = [f"y{i}" for i in range(1, n_out + 1)]
    for o in outs:
        if o not in defined:
            raise ValueError(f"Missing output {o}")
    live = set(outs)
    for op, dst, a, b in reversed(gates):
        if dst in live:
            live.add(a)
            live.add(b)
    dead = sum(1 for _, dst, _, _ in gates if dst not in live)
    max_gd = max(gd[o] for o in outs)
    max_ad = max(ad[o] for o in outs)
    return gates, counts, max_gd, max_ad, dead

def eval_bitsliced(gates, fixed_iv: bool, vecs: list) -> list:
    n_in = 512 if fixed_iv else 672
    nt = len(vecs)
    mask_all = (1 << nt) - 1
    env = {}
    for bit_i in range(n_in):
        val = 0
        for t_i, (iv_t, blk) in enumerate(vecs):
            if fixed_iv:
                w_idx, sub = divmod(bit_i, 32)
                w_val = struct.unpack_from("<I", blk, 4 * w_idx)[0]
                bit = (w_val >> sub) & 1
            else:
                if bit_i < 160:
                    w_idx, sub = divmod(bit_i, 32)
                    bit = (iv_t[w_idx] >> sub) & 1
                else:
                    w_idx, sub = divmod(bit_i - 160, 32)
                    w_val = struct.unpack_from("<I", blk, 4 * w_idx)[0]
                    bit = (w_val >> sub) & 1
            if bit:
                val |= 1 << t_i
        env[f"x{bit_i + 1}"] = val
    for op, dst, a, b in gates:
        va, vb = env[a], env[b]
        if op == "AND": env[dst] = va & vb
        elif op == "XOR": env[dst] = va ^ vb
        elif op == "XNOR": env[dst] = (va ^ vb) ^ mask_all
    return [env[f"y{i}"] for i in range(1, 161)]

def unpack_single(bits160) -> list:
    words = [0] * 5
    for bit_i in range(160):
        w_idx, sub = divmod(bit_i, 32)
        if bits160[bit_i] & 1:
            words[w_idx] |= 1 << sub
    return words

def main():
    root = os.path.dirname(os.path.abspath(__file__))
    # Verify reference against all official KATs first
    for m, exp_hex in OFFICIAL_KATS:
        p = pad_msg(m)
        h = list(IV)
        for off in range(0, len(p), 64):
            h = ref_compress(h, p[off:off + 64])
        assert struct.pack("<5I", *h).hex() == exp_hex

    index = json.load(open(os.path.join(root, "circuits", "index.json")))
    print(f"Verifying {len(index)} RIPEMD-160 circuits (ISO/IEC 10118-3 KATs + 256 vectors + mutation control)...")
    for entry in index:
        fpath = os.path.join(root, entry["file"])
        sha = hashlib.sha256(open(fpath, "rb").read()).hexdigest()
        assert sha == entry["sha256"], f"SHA-256 mismatch for {entry['file']}"

        fixed_iv = entry["fixed_iv"]
        gates, counts, max_gd, max_ad, dead = parse_and_audit(fpath, entry["inputs"], entry["outputs"])
        assert dead == 0
        assert len(gates) == entry["gates"]
        assert counts["AND"] == entry["and"]
        assert counts["XOR"] == entry["xor"]
        assert counts["XNOR"] == entry["xnor"]
        assert max_gd == entry["gd"]
        assert max_ad == entry["ad"]

        m = re.search(r"_g(\d+)_a(\d+)_gd(\d+)_ad(\d+)\.slp$", entry["file"])
        assert m and (int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4))) == (len(gates), counts["AND"], max_gd, max_ad)

        rng = random.Random(101183 + (0 if fixed_iv else 77))
        vecs = [(list(IV), pad_msg(msg)) for msg, _ in OFFICIAL_KATS[:5]]
        vecs += [(list(IV), bytes(64)), (list(IV), bytes([0xFF] * 64))]
        while len(vecs) < 256:
            iv_t = list(IV) if fixed_iv else [rng.getrandbits(32) for _ in range(5)]
            vecs.append((iv_t, bytes(rng.getrandbits(8) for _ in range(64))))

        got = eval_bitsliced(gates, fixed_iv, vecs)
        refs = [ref_compress(iv_t, blk) for iv_t, blk in vecs]
        for bit_i in range(160):
            w_idx, sub = divmod(bit_i, 32)
            exp = 0
            for t_i, rh in enumerate(refs):
                if (rh[w_idx] >> sub) & 1:
                    exp |= 1 << t_i
            assert got[bit_i] == exp, f"Functional mismatch in {entry['name']} y{bit_i+1}"

        # Also test 2-block official KAT chaining through variable-IV circuits!
        if not fixed_iv:
            msg2, expected_hex2 = OFFICIAL_KATS[5]
            p2 = pad_msg(msg2)
            assert len(p2) == 128
            h1 = unpack_single(eval_bitsliced(gates, False, [(list(IV), p2[:64])]))
            h2 = unpack_single(eval_bitsliced(gates, False, [(h1, p2[64:128])]))
            assert struct.pack("<5I", *h2).hex() == expected_hex2, f"2-block KAT mismatch on {entry['name']}"

        # Last-gate mutation control
        mut_gates = list(gates)
        op, dst, a, b = mut_gates[-1]
        mut_gates[-1] = ("XNOR" if op == "XOR" else "XOR", dst, a, b)
        mut_got = eval_bitsliced(mut_gates, fixed_iv, [vecs[0]])
        mut_exp = unpack_single(mut_got)
        assert mut_exp != refs[0], f"Mutation control FAILED on {entry['name']}!"

        print(f"  [PASS] {entry['name']:60s} G={len(gates):6d} A={counts['AND']:5d} X={counts['XOR']:5d} XN={counts['XNOR']:5d} GD={max_gd:4d} AD={max_ad:4d} NOT=0 dead=0 mut=FAIL")

    print(f"\nALL {len(index)} CIRCUITS PASSED 100% (exact counts, ISO/IEC 10118-3 KATs, 256 vectors/circuit, 0 NOT, 0 dead, mutation control PASS).")

if __name__ == "__main__":
    main()
