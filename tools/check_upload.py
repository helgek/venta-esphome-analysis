#!/usr/bin/env python3
"""Checks that this repository is private and holds no complete backup. Runs on GitHub after every upload."""
import os,re,sys
from pathlib import Path
sys.dont_write_bytecode=True;sys.path.insert(0,str(Path(__file__).parent))
from firmware import ROOT,load
STOP="Uploaded files stay in the history. Delete this repository (Settings, at the bottom), change your Wi-Fi password if a complete backup was uploaded, and start again from the template."
bad=[];files=[p for p in ROOT.rglob("*") if p.is_file() and ".git" not in p.relative_to(ROOT).parts]
firmware=[p for p in files if p.suffix.lower() in(".zip",".bin",".elf",".update")]
if firmware and os.environ.get("PRIVATE")=="false":bad.append("This repository is public, but it holds a program of Venta.")
for p in firmware:
    try:load(p);print("ok:",p.relative_to(ROOT))
    except SystemExit as e:bad.append(f"{p.relative_to(ROOT)}: {e}")
for p in files:
    if p.suffix.lower() in(".md",".txt",".json"):
        for m in re.finditer(r"\b(?:[0-9A-F]{2}[:-]){5}[0-9A-F]{2}\b",p.read_text(errors="replace"),re.I):bad.append(f"{p.relative_to(ROOT)}: contains a hardware address (MAC), please remove it.")
if bad:sys.exit("\n".join(bad+["",STOP]))
print("Nothing private found.")
