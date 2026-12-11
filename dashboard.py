"""Streamlit dashboard: eight modules. Talks to the running services."""
import io
import json
import os
import random
import tempfile
import time
import zipfile
from pathlib import Path

import httpx
import pandas as pd
import streamlit as st

import audit
import cardgen
import luhn
import schemes
import shamir
import signing

SERVICE_URL = os.environ.get("SERVICE_URL", "http://tokenization:8000")
NODE_URLS = os.environ.get(
    "NODE_URLS", "http://node1:8000,http://node2:8000,http://node3:8000").split(",")
NODE_TOKEN = os.environ.get("NODE_TOKEN", "")
AUDIT_PATH = os.environ.get("AUDIT_PATH", "/service_data/audit.jsonl")
RESULTS = Path("results")
MERCHANTS = [f"M{i}" for i in range(1, 6)]
VULNERABLE = ("B1", "B4")
NODE_HEADERS = {"x-node-token": NODE_TOKEN}
CLAIM = ("DW-FF1 raises the FF1 domain from 10^4 to 10^7, which meets NIST's minimum "
         "domain size and defeats codebook attacks built from leaked card-token pairs. "
         "It does not prevent an attacker who can submit cards for tokenization and "
         "already knows the BIN and last four digits from trying the 10,000 possible "
         "middle digits. That threat is controlled by the per-merchant tweak, "
         "authentication and rate limiting, not by domain size.")

st.set_page_config(page_title="Card tokenization framework", layout="wide")


@st.cache_data
def dataset_stats(name):
    path = Path(f"data/dataset_{name}.csv")
    if not path.exists():
        return None
    df = pd.read_csv(path, dtype={"pan": str})
    valid = int(df.pan.map(luhn.is_valid).sum())
    return {"cards": len(df), "bins": df.pan.str[:8].nunique(),
            "luhn_valid": valid, "luhn_invalid": len(df) - valid,
            "duplicates": int(df.pan.duplicated().sum()),
            "seed": int(df.seed.iloc[0]), "head": df.head(10)}


@st.cache_data
def dataset(name="A"):
    return pd.read_csv(f"data/dataset_{name}.csv", dtype={"pan": str})


@st.cache_resource
def merchant(merchant_id):
    from merchant_client import Merchant
    return Merchant(merchant_id, SERVICE_URL)


@st.cache_resource
def lab():
    import security_tests
    return security_tests.Lab()


def csv_of(name):
    path = RESULTS / name
    return pd.read_csv(path) if path.exists() else None


def show_csv(title, name):
    df = csv_of(name)
    st.subheader(title)
    if df is None:
        st.error(f"{name} not found")
    else:
        st.dataframe(df, width="stretch", hide_index=True)


def show_image(name):
    path = RESULTS / name
    if path.exists():
        st.image(str(path))
    else:
        st.error(f"{name} not found")


def node_state(url):
    try:
        r = httpx.get(url + "/admin/state", headers=NODE_HEADERS, timeout=3)
        if r.status_code == 503:
            return "offline"
        r.raise_for_status()
        info = r.json()
        return "offline" if info["offline"] else (
            "online, share stored" if info["has_share"] else "online, no share")
    except httpx.HTTPError:
        return "unreachable"


def module_generator():
    st.header("Synthetic Card Generator")
    st.warning("Synthetic data only")
    left, right = st.columns(2)
    with left:
        st.subheader("Generate")
        seed = st.number_input("Seed", 0, 10**6, 42)
        bins = st.number_input("BINs", 1, 100, 5)
        accounts = st.number_input("Accounts per BIN", 1, 5000, 1000)
        if st.button("Generate"):
            cards = [p for p, _ in cardgen.generate(bins, accounts, seed)]
            valid = sum(luhn.is_valid(c) for c in cards)
            st.table(pd.DataFrame([{
                "cards": len(cards), "BINs": len({c[:8] for c in cards}),
                "Luhn valid": valid, "Luhn invalid": len(cards) - valid,
                "duplicates": len(cards) - len(set(cards)), "seed": seed}]))
            st.dataframe(pd.DataFrame({"pan": cards[:10]}), hide_index=True)
    with right:
        st.subheader("Load")
        name = st.radio("Dataset", ["A", "B", "C"], horizontal=True)
        st.caption("C: one BIN, seed 44; 5,000 leaked pairs and 1,000 targets (S2a)")
        if st.button("Load"):
            with st.spinner("Checking"):
                info = dataset_stats(name)
            if info is None:
                st.error(f"data/dataset_{name}.csv not found")
            else:
                head = info.pop("head")
                st.table(pd.DataFrame([info]))
                st.dataframe(head, hide_index=True)


def tokenize_steps(scheme, merchant_id, pan, expiry):
    m = merchant(merchant_id)
    body = m.build_request(scheme, pan, expiry)
    r = m.http.post("/tokenize", json=body)
    if r.status_code != 200:
        return body, None, r.json().get("detail", r.text), None
    out = r.json()
    check = None
    if scheme == "P":
        record = out["record"]
        check = (signing.verify(bytes.fromhex(m.keys["mldsa"]), record,
                                bytes.fromhex(out["signature"]))
                 and record["token"] == out["token"])
    return body, out, None, check


def module_tokenization():
    st.header("Tokenization Demonstration")
    st.warning("Synthetic data only")
    df = dataset()
    c1, c2, c3 = st.columns(3)
    scheme = c1.selectbox("Scheme", list(schemes.SCHEMES), index=5)
    merchant_id = c2.selectbox("Merchant", MERCHANTS)
    row = c3.number_input("Card row in Dataset A", 0, len(df) - 1, 0)
    pan, expiry = df.pan[row], df.expiry[row]
    st.code(f"Card {pan}   expiry {expiry}")
    if scheme in VULNERABLE:
        st.warning("VULNERABLE BASELINE")
    if st.button("Tokenize"):
        body, out, error, check = tokenize_steps(scheme, merchant_id, pan, expiry)
        field = "ciphertext" if scheme != "P" else "kem_ct"
        st.subheader("1. Encrypted request (hex)")
        st.code(body[field][:240] + "...")
        st.write(f"Request size: {len(json.dumps(body))} bytes")
        if error:
            st.error(f"Service refused: {error}")
            return
        st.subheader("2. Token returned")
        st.code(out["token"])
        st.subheader("3. Signature check")
        if scheme == "P":
            _ = (st.success if check else st.error)( "ML-DSA-65 signature valid" if check else "Signature INVALID")
            st.code(out["signature"][:120] + "...")
        else:
            st.write("This scheme does not sign tokens")
        st.subheader("4. Display field")
        st.code(out["display"])
    if st.button("Same card at all five merchants (P)"):
        rows = []
        for mid in MERCHANTS:
            _, out, error, _ = tokenize_steps("P", mid, pan, expiry)
            rows.append({"merchant": mid, "token": out["token"] if out else error})
        st.table(pd.DataFrame(rows))


def module_nodes():
    st.header("Key Node Management")
    st.warning("Synthetic data only")
    cols = st.columns(3)
    for i, (col, url) in enumerate(zip(cols, NODE_URLS), 1):
        with col:
            state = node_state(url)
            st.subheader(f"Node {i}")
            _ = (st.success if state.startswith("online") else st.error)(state)
            if st.button("Stop", key=f"stop{i}"):
                httpx.post(url + "/admin/offline", json={"offline": True},
                           headers=NODE_HEADERS, timeout=3)
                st.rerun()
            if st.button("Restart", key=f"start{i}"):
                httpx.post(url + "/admin/offline", json={"offline": False},
                           headers=NODE_HEADERS, timeout=3)
                st.rerun()
    online = sum(node_state(u).startswith("online") for u in NODE_URLS)
    st.write(f"Nodes online: {online} of 3")
    if st.button("Tokenize one card with P now"):
        pan, expiry = dataset().iloc[0][["pan", "expiry"]]
        start = time.perf_counter()
        _, out, error, check = tokenize_steps("P", "M1", pan, expiry)
        ms = (time.perf_counter() - start) * 1000
        if error:
            st.error(f"Refused safely: {error} ({ms:.0f} ms)")
        else:
            st.success(f"Token {out['token']} issued, signature valid: {check} ({ms:.0f} ms)")

    st.subheader("One share reveals nothing")
    secret = os.urandom(32)
    shares = shamir.split(secret)
    x, y = shares[0]
    st.write(f"Share held by node 1: x = {x}, y = {y}")
    try:
        shamir.rebuild([shares[0]])
    except ValueError as e:
        st.write(f"Rebuild from this share alone: {e}")
    for label, guess in (("candidate key 1", os.urandom(32)), ("candidate key 2", os.urandom(32))):
        s = int.from_bytes(guess, "big")
        slope = (y - s) % shamir.PRIME
        ok = (s + slope * x) % shamir.PRIME == y
        st.write(f"{label} {guess.hex()[:24]}...: a polynomial through the share exists: {ok}")
    st.write("Every candidate key fits the one share equally well.")


def run_attack(scheme, pan, expiry, attack, k, oracle):
    import security_tests as st_
    L = lab()
    start = time.perf_counter()
    queries, found = 0, False
    if attack == "S1 dictionary":
        seen = bytes.fromhex(L.request(scheme, pan, expiry)["ciphertext"])
        for queries, (_, card) in enumerate(st_.candidates(pan), 1):
            if bytes.fromhex(L.request(scheme, card, expiry)["ciphertext"]) == seen:
                found = card == pan
                break
    elif attack == "S2b oracle enumeration":
        stolen = L.token(scheme, pan, "M1")
        for queries, (_, card) in enumerate(st_.candidates(pan), 1):
            if L.token(scheme, card, oracle) == stolen:
                found = card == pan
                break
    else:
        part = lambda t: t[8:12] if scheme == "B4" else t[8:15] if scheme == "P" else t
        plain = lambda c: c[8:12] if scheme == "B4" else c[8:15]
        book = {part(L.token(scheme, c, "M1")): plain(c) for c in dataset("C").pan[:k]}
        queries = len(book)
        found = book.get(part(L.token(scheme, pan, oracle))) == plain(pan)
    return queries, found, time.perf_counter() - start


def module_attacks():
    import security_tests as st_
    st.header("Attack Laboratory")
    st.warning("Synthetic data only")
    st.info(CLAIM)
    c1, c2, c3, c4 = st.columns(4)
    scheme = c1.selectbox("Scheme", list(schemes.SCHEMES), index=3)
    attack = c2.selectbox("Attack", ["S1 dictionary", "S2a codebook", "S2b oracle enumeration"])
    codebook = attack == "S2a codebook"
    if codebook:
        df = dataset("C")
        df = df[df.role == "target"].reset_index(drop=True)
    else:
        df = dataset()
    row = c3.number_input(f"Target row in Dataset {'C (targets)' if codebook else 'A'}",
                          0, len(df) - 1, 0)
    where = c4.selectbox("Attacker uses merchant", ["M1", "M2"])
    k = st.select_slider("Leaked pairs k (S2a)", [100, 1000, 5000], 1000)
    pan, expiry = df.pan[row], df.expiry[row]
    st.code(f"Target {pan}")
    if scheme == "B1":
        st.warning("VULNERABLE BASELINE: unpadded (worst-case) reading of Saha et al. (2025)")
    elif scheme == "B4":
        st.warning("VULNERABLE BASELINE")
    if st.button("Run attack"):
        with st.spinner("Attacking"):
            queries, found, seconds = run_attack(scheme, pan, expiry, attack, k, where)
        result = {"scheme": scheme, "attack": attack}
        if codebook:
            result["leaked pairs used"] = k if scheme in ("B4", "P") else queries
        else:
            result["candidates tried (of 10,000)"] = queries
            result["of which Luhn-valid"] = st_.luhn_valid_up_to(pan, queries)
        if attack == "S2b oracle enumeration":
            result["minutes at 100 per minute"] = round(queries / 100, 2)
        result.update({"seconds": round(seconds, 3), "card recovered": found})
        st.table(pd.DataFrame([result]))
        _ = (st.error if found else st.success)("Card recovered" if found else "Card not recovered")
    for title, name in (("S1 dictionary attack", "S1_dictionary.csv"),
                        ("S2a codebook attack (Dataset C)", "S2a_codebook.csv"),
                        ("S2b oracle enumeration (limit off)", "S2b_oracle.csv"),
                        ("S2b live run with the 100 per minute limit", "S2b_limit.csv")):
        show_csv(title, name)


def module_performance():
    st.header("Performance Benchmarks")
    for title, name in (("Latency summary", "perf/latency_summary.csv"),
                        ("Throughput", "perf/throughput.csv"),
                        ("Sizes", "perf/sizes.csv"),
                        ("Primitive operations", "perf/primitives.csv"),
                        ("Availability under key node failure", "perf/availability.csv")):
        show_csv(title, name)
    a, b, c = st.columns(3)
    with a:
        show_image("analysis/latency.png")
    with b:
        show_image("analysis/throughput.png")
    with c:
        show_image("analysis/sizes.png")


def module_comparison():
    st.header("Comparison with Reference Studies")
    st.info(CLAIM)
    st.caption("Saha et al. (2025) do not specify a padding scheme; B1 is the unpadded "
               "(worst-case) reading of their design, B2 (RSA-OAEP) the best-practice reading.")
    table = csv_of("analysis/comparison_table.csv")
    st.subheader("Consolidated comparison")
    if table is None:
        st.error("analysis/comparison_table.csv not found")
    else:
        flipped = table.set_index("scheme").T.astype(str)
        flipped.index = [i.replace("_", " ") for i in flipped.index]
        flipped.index.name = "metric"
        st.dataframe(flipped, width="stretch", height=35 * (len(flipped) + 1) + 3)
    show_csv("Latency tests, P versus each baseline (Holm-corrected)", "analysis/latency_tests.csv")
    show_csv("Fisher exact tests on attack success (Holm-corrected)", "analysis/fisher_tests.csv")
    show_csv("Measured cost of post-quantum protection", "analysis/pq_overhead.csv")
    show_image("analysis/tradeoff.png")


def module_audit():
    st.header("Audit Log Viewer")
    path = Path(AUDIT_PATH)
    if not path.exists():
        st.error("No audit log yet: issue a token with scheme P first")
        return
    log = audit.AuditLog(path)
    entries = log.entries()
    keys = httpx.get(SERVICE_URL + "/public-keys", timeout=10).json()
    public = bytes.fromhex(keys["mldsa"])
    rows = []
    for i, e in enumerate(entries):
        r = e["record"]
        status = ""
        if r.get("event") == "issue":
            rec = {k: r[k] for k in ("token", "merchant_id", "key_version", "timestamp")}
            status = "valid" if signing.verify(public, rec, bytes.fromhex(r["signature"])) else "INVALID"
        rows.append({"#": i, "event": r.get("event"), "merchant": r.get("merchant_id"),
                     "token": r.get("token"), "signature": status,
                     "hash": e["hash"][:16]})
    st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
    broken = log.verify()
    _ = (st.success if broken is None else st.error)( f"Hash chain intact: {len(entries)} entries" if broken is None else f"Hash chain broken at entry {broken}")
    st.subheader("Alter a record")
    if entries:
        index = st.number_input("Entry to alter", 0, len(entries) - 1, 0)
        if st.button("Alter a copy and verify"):
            with tempfile.TemporaryDirectory() as tmp:
                copy = Path(tmp) / "copy.jsonl"
                altered = [dict(e) for e in entries]
                altered[index] = {**altered[index], "record": {
                    **altered[index]["record"], "tampered": True}}
                copy.write_text("".join(json.dumps(e) + "\n" for e in altered))
                where = audit.AuditLog(copy).verify()
            _ = st.error(f"Chain breaks at entry {where}") if where is not None else st.success("Not detected")


def module_export():
    st.header("Export Results")
    files = sorted(p for p in RESULTS.rglob("*")
                   if p.suffix in (".csv", ".png", ".json") and "quick" not in str(p))
    if not files:
        st.error("No results found")
        return
    names = [str(p.relative_to(RESULTS)) for p in files]
    chosen = st.selectbox("File", names)
    path = RESULTS / chosen
    st.download_button("Download file", path.read_bytes(), file_name=path.name)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        for p in files:
            z.write(p, str(p.relative_to(RESULTS)))
    st.download_button("Download everything (ZIP)", buffer.getvalue(),
                       file_name="results_export.zip")
    st.dataframe(pd.DataFrame({"file": names}), hide_index=True)


MODULES = {"1. Synthetic Card Generator": module_generator,
           "2. Tokenization Demonstration": module_tokenization,
           "3. Key Node Management": module_nodes,
           "4. Attack Laboratory": module_attacks,
           "5. Performance Benchmarks": module_performance,
           "6. Comparison with Reference Studies": module_comparison,
           "7. Audit Log Viewer": module_audit,
           "8. Export Results": module_export}
choice = st.sidebar.radio("Module", list(MODULES))
MODULES[choice]()
