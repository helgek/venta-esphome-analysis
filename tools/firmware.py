#!/usr/bin/env python3
"""Reads the program of an ESP32 device offline. It never contacts a device or the internet.

  tools/firmware.py info                 version, checksum, segments, comparison with the AH510
  tools/firmware.py strings [pattern]    texts with their address (pattern: regular expression)
  tools/firmware.py uses <address|text>  functions that use this address or text
  tools/firmware.py show <address>       disassembly of the function at or around this address
  tools/firmware.py callers <address>    calls of a function, with the constant arguments
  tools/firmware.py pins                 functions that are called with pin numbers or bus addresses, best candidates first

The program is taken from input/venta-original-app.zip, or give another file with --file.
Needs: python3 -m pip install "capstone>=6" (not for info and strings)."""
import argparse,collections,hashlib,io,re,struct,sys,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
AH510="4b00c61c1915aaff71788f744b840d409e991e4654d9f92dd7a413c15849c542" # Venta Original Firmware 1.0.0.6
FULL="This is a complete copy of the memory. It can contain your Wi-Fi password: keep it out of this repository, also a private one.\nUse the backup \"program only\" (venta-original-app.zip)."

def load(path):
    data=path.read_bytes()
    if data[:2]==b"PK":
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            images=[i for i in z.infolist() if i.filename.endswith(".bin")]
            if len(images)!=1 or images[0].file_size>0x1000000:sys.exit(f"{path.name}: expected exactly one program in the ZIP file.")
            data=z.read(images[0])
    if len(data)>=0x200000 and (data[0]!=0xE9 or len(data)%0x100000==0):sys.exit(FULL)
    if data[:1]!=b"\xe9":sys.exit(f"{path.name} is not an ESP32 program.")
    return data

class Image:
    def __init__(s,data):
        s.data=data;s.segments=[];pos=24
        for _ in range(data[1]):
            start,size=struct.unpack_from("<II",data,pos);s.segments.append((start,size,pos+8));pos+=8+size
        if pos>len(data):sys.exit("The program is incomplete.")
        s.code=[(a,n,p) for a,n,p in s.segments if 0x40080000<=a<0x400C0000 or 0x400C2000<=a<0x40C00000];s._starts=None
        s.end=(pos|15)+1
    def at(s,address):
        for a,n,p in s.segments:
            if a<=address<a+n:return p+address-a
    def address(s,pos):
        for a,n,p in s.segments:
            if p<=pos<p+n:return a+pos-p
    def word(s,address):
        p=s.at(address);return struct.unpack_from("<I",s.data,p)[0] if p is not None and p+4<=len(s.data) else None
    def text(s,address):
        p=s.at(address)
        if p is None or not 0x3F400000<=address<0x40000000:return None
        t=s.data[p:p+200].split(b"\0")[0]
        return t.decode() if len(t)>1 and all(c in(9,10,13) or 32<=c<127 for c in t) else None
    def starts(s): # functions begin with ENTRY a1, aligned to 4 bytes
        if s._starts is None:
            s._starts=sorted(a+i for a,n,p in s.code for i in range(0,n-3,4) if s.data[p+i]==0x36 and s.data[p+i+1]&15==1)
        return s._starts
    def around(s,address):
        import bisect
        i=bisect.bisect_right(s.starts(),address)-1;return s.starts()[i] if i>=0 else address
    def instructions(s,start,limit=0x8000):
        global MD
        if "MD" not in globals():
            try:import capstone
            except ImportError:sys.exit('Please run: python3 -m pip install "capstone>=6"')
            MD=capstone.Cs(capstone.CS_ARCH_XTENSA,capstone.CS_MODE_XTENSA_ESP32)
        import bisect
        i=bisect.bisect_right(s.starts(),start);seg=next((a+n for a,n,p in s.code if a<=start<a+n),start)
        stop=min(seg,start+limit,s.starts()[i] if i<len(s.starts()) else seg);pc=start;d=s.data
        while pc+3<=stop:
            p=s.at(pc);b=d[p:p+3]
            if b[0]&15==12 and b[0]&0x80: # short branches, which Capstone does not know
                yield pc,"bnez.n" if b[0]&0x40 else "beqz.n",[f"a{b[1]&15}"],pc+4+((b[0]>>4&3)<<4|b[1]>>4);pc+=2;continue
            w=int.from_bytes(b,"little")
            if b[0]&15==5: # CALL0/4/8/12
                o=w>>6;o-=(1<<18) if o>>17 else 0;yield pc,f"call{(b[0]>>4&3)*4}",[],(pc&~3)+4+(o<<2);pc+=3;continue
            if b[0]&15==1: # L32R loads a constant
                yield pc,"l32r",[f"a{b[0]>>4}"],((pc+3)&~3)+(((b[1]|b[2]<<8)-0x10000)<<2);pc+=3;continue
            x=next(MD.disasm(b,pc,1),None)
            if x is None:yield pc,"?",[],None;pc+=1;continue
            ops=[o.strip() for o in x.op_str.split(",")] if x.op_str else [];target=None
            if ops and ops[-1].startswith(". "):target=pc+int(ops[-1][2:].replace("+",""),0);ops=ops[:-1]
            yield pc,x.mnemonic.strip(),ops,target;pc+=x.size
    def calls(s): # every call with the constants that are known at that point
        for f in s.starts():
            r={}
            for pc,m,o,t in s.instructions(f):
                if m in("call8","callx8"):
                    to=t if m=="call8" else r.get(o[0]) if o else None
                    if to:yield f,pc,to,tuple(r.get(f"a{n}") for n in range(10,14))
                    r={k:v for k,v in r.items() if int(k[1:])<8}
                elif m=="l32r":r[o[0]]=s.word(t)
                elif m in("movi","movi.n"):
                    try:r[o[0]]=int(o[1],0)&0xFFFFFFFF
                    except ValueError:r.pop(o[0],None)
                elif m in("mov.n","mov") and len(o)>1:r[o[0]]=r.get(o[1])
                elif m=="or" and len(o)==3 and o[1]==o[2]:r[o[0]]=r.get(o[1])
                elif o and re.fullmatch(r"a\d+",o[0]) and not m.startswith(("s8","s16","s32","b")):r.pop(o[0],None)

def number(v):return "?" if v is None else str(v) if v<256 else hex(v)
def info(i,name):
    d=i.data;print("File:        ",name);p=i.at(next((a for a,n,q in i.segments if 0x3F400000<=a<0x3F800000),0))
    if p is not None and struct.unpack_from("<I",d,p)[0]==0xABCD5432:
        t=lambda o,n:d[p+o:p+o+n].split(b"\0")[0].decode(errors="replace")
        print("Version:     ",t(16,32));print("Name:        ",t(48,32));print("Built:       ",t(96,16),t(80,16));print("ESP-IDF:     ",t(112,32))
    size=i.end+(32 if d[23]==1 else 0);whole=hashlib.sha256(d).hexdigest();print("Size:        ",len(d),"bytes, program",size);print("SHA-256:     ",whole)
    if d[23]==1:print("Own checksum:","correct" if hashlib.sha256(d[:i.end]).digest()==d[i.end:i.end+32] else "WRONG, the file is damaged")
    print("Known:       ","yes, Venta AH510 with version 1.0.0.6" if whole==AH510 else "no, not the program of the AH510");print("Segments:")
    for a,n,p in i.segments:print(f"  {a:#010x}  {n:8d} bytes  {'program' if (a,n,p) in i.code else 'data'}")
def strings(i,pattern):
    for m in re.finditer(rb"[\x09\x0a\x0d\x20-\x7e]{4,}",i.data):
        a=i.address(m.start());t=m[0].decode()
        if a and re.search(pattern or ".",t,re.I):print(f"{a:#010x}  {t[:160]!r}")
def value(i,x):
    if re.fullmatch(r"0x[0-9a-fA-F]+",x):return [int(x,16)]
    r=[i.address(m.start()+1) for m in re.finditer(re.escape(b"\0"+x.encode()),i.data)]
    if not r:sys.exit("Text not found. It has to begin exactly like this; look it up with: strings")
    return [a for a in r if a]
def uses(i,x):
    v=set(value(i,x))
    for f in i.starts():
        for pc,m,o,t in i.instructions(f):
            if m=="l32r" and i.word(t) in v or m.startswith("call") and t in v:print(f"{pc:#010x} in function {f:#010x}")
def show(i,x):
    f=i.around(int(x,16))
    for pc,m,o,t in i.instructions(f):
        c=""
        if m=="l32r":w=i.word(t);s=i.text(w) if w else None;c=f"  = {number(w)}"+(f"  {s[:80]!r}" if s else "")
        print(f"{pc:#010x}  {m:9s}{', '.join(o)}"+(f"{', ' if o else ''}{t:#x}" if t is not None and m!="l32r" else "")+c)
def callers(i,x):
    to=int(x,16)
    for f,pc,t,a in i.calls():
        if t==to:print(f"{pc:#010x} in function {f:#010x}  arguments: {', '.join(map(number,a))}")
def pins(i):
    print("Constants of the first two arguments. In Arduino programs pinMode, digitalWrite and digitalRead take the pin first;\nown functions of Venta take the bus address first (AH510: display 0x38, sensor 0x70). Candidates only: check each with callers and show.\n")
    usable=set(range(0,40))-{6,7,8,9,10,11,20,24,28,29,30,31};first=collections.defaultdict(list)
    for f,pc,t,a in i.calls():
        if a[0] is not None:first[t].append(a[0])
    good=[(len(set(v)),t,v) for t,v in first.items() if len(set(v))>=3 and all(x in usable for x in v)]
    for n,t,v in sorted(good,reverse=True)[:12]:print(f"pin first     {t:#010x}  {len(v):3d} calls  pins {sorted(set(v))}")
    bus=[(len(v),t,v) for t,v in first.items() if len(set(v))<=6 and {0x38,0x70}&set(v) and all(8<=x<0x78 for x in v)]
    for n,t,v in sorted(bus,reverse=True)[:12]:print(f"address first {t:#010x}  {n:3d} calls  {[hex(x) for x in sorted(set(v))]}")
def main():
    p=argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command",choices=["info","strings","uses","show","callers","pins"]);p.add_argument("what",nargs="?");p.add_argument("--file",type=Path,default=ROOT/"input/venta-original-app.zip")
    a=p.parse_args()
    if not a.file.exists():sys.exit(f"{a.file} is missing, see README.md.")
    if a.command in("uses","show","callers") and not a.what:p.error("an address is needed")
    i=Image(load(a.file))
    if a.command=="info":info(i,a.file.name)
    elif a.command=="pins":pins(i)
    else:{"strings":strings,"uses":uses,"show":show,"callers":callers}[a.command](i,a.what)
if __name__=="__main__":
    try:main()
    except BrokenPipeError:pass
