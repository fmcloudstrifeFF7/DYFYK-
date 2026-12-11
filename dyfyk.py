#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
D.Y.F.Y.K  -  "Did You Forget Your Keys"
iOS keychain-backup decryptor with a simple forensic dashboard.

GUI: Tkinter (bundled with Python on Windows - no extra install for the UI).
Dependency for decryption: cryptography   ->   pip install cryptography
"""
import sys, os, re, json, csv, hashlib, datetime, plistlib, threading
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

APP_NAME = "D.Y.F.Y.K"
APP_SUB  = "Did You Forget Your Keys  -  iOS keychain decryptor"
VERSION  = "1.0"

# ============================ decryption engine =============================
def resolve_sf(blob):
    arc  = plistlib.loads(blob); objs = arc["$objects"]
    top  = objs[arc["$top"]["root"].data]
    g    = lambda n: bytes(objs[top[n].data])
    return g("SFInitializationVector"), g("SFCiphertext"), g("SFAuthenticationCode")

def gcm(key, iv, ct, tag):
    c = Cipher(algorithms.AES(key), modes.GCM(iv, tag)).decryptor()
    return c.update(ct) + c.finalize()

def der_tlv(buf, i):
    tag = buf[i]; i += 1; ln = buf[i]; i += 1
    if ln & 0x80:
        n = ln & 0x7f; ln = int.from_bytes(buf[i:i+n], "big"); i += n
    return tag, buf[i:i+ln], i + ln

def der_value(tag, body):
    if tag in (0x0c, 0x13, 0x16, 0x1a, 0x17, 0x18):
        try: return body.decode("utf-8").rstrip("\x00")
        except Exception: return body.hex()
    if tag == 0x02: return int.from_bytes(body, "big")
    if tag == 0x01: return body != b"\x00"
    if tag == 0x04:
        try:
            s = body.decode("utf-8")
            if s and all((32 <= ord(c) < 127) or c in "\t\n\r" for c in s): return s
        except Exception: pass
        return body.hex()
    return body.hex()

def parse_attrs(der):
    out = {}
    try:
        _, content, _ = der_tlv(der, 0); i = 0
        while i < len(content):
            _, seq, i = der_tlv(content, i); j = 0
            kt, kb, j = der_tlv(seq, j); vt, vb, j = der_tlv(seq, j)
            out[str(der_value(kt, kb))] = der_value(vt, vb)
    except Exception:
        pass
    return out

def find_plist(folder):
    cands = [f for f in os.listdir(folder) if f.lower().endswith(".plist")]
    if not cands: return None
    cands.sort(key=lambda f: (0 if "keychain" in f.lower() else 1, f.lower()))
    return os.path.join(folder, cands[0])

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""): h.update(chunk)
    return h.hexdigest()

def decrypt_all(plist_path, meta, filter_text="", include_secrets=True, progress=None):
    """Decrypt entries; return (records, stats). meta = dict(examiner,case,exhibit)."""
    with open(plist_path, "rb") as f:
        pl = plistlib.load(f)
    if "classKeyIdxToUnwrappedMetadataClassKey" not in pl or "keychainEntries" not in pl:
        raise ValueError("Not a backup_keychain_v2 .plist (missing expected keys).")
    mkeys   = {int(k): bytes(v) for k, v in pl["classKeyIdxToUnwrappedMetadataClassKey"].items()}
    entries = pl["keychainEntries"]
    needle  = filter_text.strip().lower()
    records, ok, err = [], 0, 0
    for i, e in enumerate(entries):
        if progress and i % 50 == 0: progress(i, len(entries))
        try:
            ck   = mkeys[int(e["classKeyIdx"])]
            ikey = gcm(ck, *resolve_sf(e["metadata"]["wrappedKey"]))
            attrs = parse_attrs(gcm(ikey, *resolve_sf(e["metadata"]["ciphertext"])))
            ok += 1
        except Exception:
            err += 1; continue
        secret = ""
        if include_secrets:
            try:
                sder = gcm(bytes(e["data"]["unwrappedKey"]), *resolve_sf(e["data"]["ciphertext"]))
                sa = parse_attrs(sder)
                secret = sa.get("v_Data", sa.get("v_Ref", ""))
            except Exception:
                secret = "[secret decrypt failed]"
        rec = {
            "index": i, "rowID": e.get("rowID"), "table": e.get("table"),
            "service": attrs.get("svce", ""), "server": attrs.get("srvr", ""),
            "account": attrs.get("acct", ""), "group": attrs.get("agrp", ""),
            "created": attrs.get("cdat", ""), "secret": secret,
        }
        if needle:
            hay = " ".join(str(v) for v in rec.values()).lower()
            if needle not in hay: continue
        records.append(rec)
    if progress: progress(len(entries), len(entries))
    return records, {"ok": ok, "err": err, "total": len(entries)}

def write_outputs(records, stats, plist_path, out_dir, meta, formats):
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.datetime.now().astimezone()
    src_hash = sha256_file(plist_path)
    base = "DYFYK"
    if meta.get("case"):    base += "_" + re.sub(r"[^A-Za-z0-9._-]", "", meta["case"])
    if meta.get("exhibit"): base += "_" + re.sub(r"[^A-Za-z0-9._-]", "", meta["exhibit"])
    written = []
    header = {
        "tool": f"{APP_NAME} v{VERSION}", "examiner": meta.get("examiner",""),
        "case_number": meta.get("case",""), "exhibit_number": meta.get("exhibit",""),
        "source_file": os.path.basename(plist_path), "source_sha256": src_hash,
        "generated": stamp.isoformat(timespec="seconds"),
        "entries_total": stats["total"], "entries_decrypted": stats["ok"],
        "entries_failed": stats["err"], "entries_reported": len(records),
    }
    if "txt" in formats:
        p = os.path.join(out_dir, base + "_decrypted.txt")
        with open(p, "w", encoding="utf-8") as w:
            w.write(f"{APP_NAME}  -  Keychain Decryption Report\n")
            w.write("=" * 70 + "\n")
            for k, v in header.items():
                w.write(f"{k.replace('_',' ').title():22}: {v}\n")
            w.write("WARNING: contains plaintext secrets. Handle as evidence; store securely.\n")
            w.write("=" * 70 + "\n\n")
            for r in records:
                w.write(f"#{r['index']}  rowID {r['rowID']}  table {r['table']}\n")
                for lab, key in (("service","service"),("server","server"),
                                 ("account","account"),("group","group"),("created","created")):
                    if r[key]: w.write(f"    {lab:8}: {r[key]}\n")
                w.write(f"    secret  : {r['secret']}\n\n")
        written.append(p)
    if "csv" in formats:
        p = os.path.join(out_dir, base + "_decrypted.csv")
        with open(p, "w", encoding="utf-8", newline="") as w:
            cols = ["index","rowID","table","service","server","account","group","created","secret"]
            cw = csv.DictWriter(w, fieldnames=cols); cw.writeheader()
            for r in records: cw.writerow(r)
        written.append(p)
    if "json" in formats:
        p = os.path.join(out_dir, base + "_decrypted.json")
        with open(p, "w", encoding="utf-8") as w:
            json.dump({"report": header, "entries": records}, w, indent=2, default=str)
        written.append(p)
    return written, header

# ================================ GUI =======================================
def run_gui():
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox

    BG="#0d1117"; CARD="#161b22"; FG="#c9d1d9"; ACC="#3fb950"; MUT="#8b949e"; FLD="#0b0f14"
    root = tk.Tk()
    root.title(f"{APP_NAME} - {VERSION}")
    root.configure(bg=BG); root.geometry("760x680"); root.minsize(720,640)

    st = ttk.Style(); st.theme_use("clam")
    st.configure("TFrame", background=BG)
    st.configure("Card.TLabelframe", background=CARD, foreground=ACC, bordercolor="#30363d")
    st.configure("Card.TLabelframe.Label", background=CARD, foreground=ACC, font=("Segoe UI",10,"bold"))
    st.configure("TLabel", background=CARD, foreground=FG, font=("Segoe UI",10))
    st.configure("Head.TLabel", background=BG, foreground=FG)
    st.configure("TButton", font=("Segoe UI",10))
    st.configure("Go.TButton", font=("Segoe UI",11,"bold"))
    st.configure("TCheckbutton", background=CARD, foreground=FG)
    st.configure("Horizontal.TProgressbar", background=ACC, troughcolor=FLD)

    # header
    hdr = tk.Frame(root, bg=BG); hdr.pack(fill="x", padx=18, pady=(16,6))
    tk.Label(hdr, text="D.Y.F.Y.K", bg=BG, fg=ACC, font=("Consolas",26,"bold")).pack(anchor="w")
    tk.Label(hdr, text=APP_SUB, bg=BG, fg=MUT, font=("Segoe UI",10)).pack(anchor="w")

    def card(title):
        f = ttk.LabelFrame(root, text=title, style="Card.TLabelframe")
        f.pack(fill="x", padx=18, pady=8, ipady=6); return f

    def entry_row(parent, label, r, browse=None, var=None):
        ttk.Label(parent, text=label).grid(row=r, column=0, sticky="w", padx=12, pady=6)
        v = var or tk.StringVar()
        e = tk.Entry(parent, textvariable=v, bg=FLD, fg=FG, insertbackground=FG,
                     relief="flat", font=("Consolas",10)); 
        e.grid(row=r, column=1, sticky="we", padx=8, pady=6)
        parent.columnconfigure(1, weight=1)
        if browse:
            ttk.Button(parent, text="Browse…", command=browse).grid(row=r, column=2, padx=(0,12))
        return v

    # case info
    c1 = card("Case information")
    v_exam = entry_row(c1, "Examiner / Username", 0)
    v_case = entry_row(c1, "Case number", 1)
    v_exh  = entry_row(c1, "Exhibit number", 2)

    # evidence
    c2 = card("Evidence  -  keychain backup (.plist)")
    v_kc = tk.StringVar()
    def pick_kc():
        p = filedialog.askopenfilename(title="Select keychain backup",
                filetypes=[("Property list","*.plist"),("All files","*.*")])
        if p: v_kc.set(p)
    entry_row(c2, "Keychain file", 0, browse=pick_kc, var=v_kc)
    v_filter = entry_row(c2, "Filter (optional, e.g. signal)", 1)

    # output
    c3 = card("Output")
    v_out = tk.StringVar()
    def pick_out():
        p = filedialog.askdirectory(title="Select output folder")
        if p: v_out.set(p)
    entry_row(c3, "Output folder", 0, browse=pick_out, var=v_out)
    fmts = tk.Frame(c3, bg=CARD); fmts.grid(row=1, column=0, columnspan=3, sticky="w", padx=12, pady=4)
    v_txt = tk.BooleanVar(value=True); v_csv = tk.BooleanVar(value=True); v_json= tk.BooleanVar(value=False)
    v_sec = tk.BooleanVar(value=True)
    for t,var in (("Text report (.txt)",v_txt),("Spreadsheet (.csv)",v_csv),
                  ("Data (.json)",v_json),("Include secret values",v_sec)):
        ttk.Checkbutton(fmts, text=t, variable=var).pack(side="left", padx=(0,14))

    # action + progress + log
    act = tk.Frame(root, bg=BG); act.pack(fill="x", padx=18, pady=(6,2))
    pb = ttk.Progressbar(act, mode="determinate"); pb.pack(fill="x", side="left", expand=True, padx=(0,10))
    go = ttk.Button(act, text="Decrypt", style="Go.TButton")
    go.pack(side="right")
    log = tk.Text(root, height=9, bg=FLD, fg=FG, relief="flat", font=("Consolas",9),
                  insertbackground=FG); log.pack(fill="both", expand=True, padx=18, pady=(8,16))
    def logln(s): log.insert("end", s+"\n"); log.see("end"); root.update_idletasks()

    def set_prog(done, total):
        pb["maximum"]=total; pb["value"]=done; root.update_idletasks()

    def worker():
        kc = v_kc.get().strip()
        if not kc:
            folder = os.path.dirname(os.path.abspath(sys.argv[0])) if not getattr(sys,"frozen",False) else os.path.dirname(sys.executable)
            auto = find_plist(folder)
            if auto: kc = auto; v_kc.set(kc); logln(f"[auto] detected: {kc}")
        if not kc or not os.path.isfile(kc):
            messagebox.showerror(APP_NAME, "Please choose a keychain .plist file."); go.config(state="normal"); return
        out = v_out.get().strip() or os.path.join(os.path.dirname(kc), "output")
        meta = {"examiner":v_exam.get().strip(), "case":v_case.get().strip(), "exhibit":v_exh.get().strip()}
        formats = [n for n,v in (("txt",v_txt),("csv",v_csv),("json",v_json)) if v.get()]
        if not formats: formats=["txt"]
        try:
            logln("Hashing source for integrity…")
            logln("SHA-256: " + sha256_file(kc))
            logln("Decrypting entries…")
            recs, stats = decrypt_all(kc, meta, v_filter.get(), v_sec.get(), progress=set_prog)
            logln(f"Decrypted {stats['ok']} / {stats['total']} entries ({stats['err']} failed).")
            written, header = write_outputs(recs, stats, kc, out, meta, formats)
            logln(f"Reported {len(recs)} entries.")
            for p in written: logln("Wrote: " + p)
            messagebox.showinfo(APP_NAME, "Done.\n\n" + "\n".join(written))
        except Exception as ex:
            logln("ERROR: " + str(ex)); messagebox.showerror(APP_NAME, str(ex))
        finally:
            go.config(state="normal")

    def start():
        go.config(state="disabled"); log.delete("1.0","end")
        threading.Thread(target=worker, daemon=True).start()
    go.config(command=start)

    logln(f"{APP_NAME} v{VERSION} ready. Choose a keychain file (or drop the .plist next to this app) and press Decrypt.")
    root.mainloop()

if __name__ == "__main__":
    run_gui()
