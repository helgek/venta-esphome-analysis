"""Reads an upload: finds the program of Venta in it and prepares it for Ghidra. Never contacts anything."""
import base64,hashlib,io,json,re,struct,zipfile,zlib
from pathlib import Path
AH510="4b00c61c1915aaff71788f744b840d409e991e4654d9f92dd7a413c15849c542" # Venta Original Firmware 1.0.0.6
LAYOUT=[("nvs",0x9000,0x5000),("otadata",0xE000,0x2000),("app0",0x10000,0x1E0000),("app1",0x1F0000,0x1E0000),("eeprom",0x3D0000,0x8000),("spiffs",0x3D8000,0x28000)]
CHIPS={0:"ESP32",2:"ESP32-S2",5:"ESP32-C3",9:"ESP32-S3",12:"ESP32-C2",13:"ESP32-C6",16:"ESP32-H2"}
OWN=("venta-ah510","venta-diagnostic","venta-esphome") # programs of this project
class Problem(Exception):pass

class Image:
    def __init__(s,data):
        if len(data)<48 or data[0]!=0xE9:raise Problem("not_esp32")
        s.chip=CHIPS.get(struct.unpack_from("<H",data,12)[0],"unknown");s.segments=[];pos=24
        for _ in range(data[1]):
            if pos+8>len(data):raise Problem("damaged")
            start,size=struct.unpack_from("<II",data,pos);s.segments.append((start,size,pos+8));pos+=8+size
        end=(pos|15)+1
        if end+32*data[23]>len(data):raise Problem("damaged")
        if data[23]==1 and hashlib.sha256(data[:end]).digest()!=data[end:end+32]:raise Problem("damaged")
        s.data=data[:end+32*(data[23]==1)];s.sha=hashlib.sha256(s.data).hexdigest();s.entry=struct.unpack_from("<I",data,4)[0]
        s.code=[x for x in s.segments if 0x40080000<=x[0]<0x400C0000 or 0x400C2000<=x[0]<0x40C00000]
        s.name=s.version=s.built=s.idf=""
        for a,n,p in s.segments[:1]:
            if data[p:p+4]==b"\x32\x54\xcd\xab":
                t=lambda o,n:data[p+o:p+o+n].split(b"\0")[0].decode(errors="replace")
                s.version,s.name,s.idf=t(16,32),t(48,32),t(112,32);s.built=(t(96,16)+" "+t(80,16)).strip()
    def starts(s): # functions begin with ENTRY a1, aligned to 4 bytes
        return sorted(a+i for a,n,p in s.code for i in range(0,n-3,4) if s.data[p+i]==0x36 and s.data[p+i+1]&15==1)
    def prints(s): # one short checksum per function, without the addresses in it: {address: checksum}
        r={};begin=s.starts()
        for a,n,p in s.code:
            f=[x for x in begin if a<=x<a+n]
            for x,y in zip(f,f[1:]+[a+n]):
                b=bytearray(s.data[p+x-a:p+y-a]);i=0
                while i+3<=len(b):
                    if b[i]&15 in(1,5):b[i]&=15 if b[i]&15==1 else 63;b[i+1]=b[i+2]=0 # L32R and CALL hold addresses
                    i+=2 if 8<=b[i]&15<=13 else 3
                r[x]=hashlib.sha256(bytes(b).rstrip(b"\0")).digest()[:4]
        return r
    def elf(s): # the format that Ghidra opens directly, with the start of every function
        text=b"\0.symtab\0.strtab\0.shstrtab\0";names=b"\0";symbols=bytes(16);heads=body=b"";n=len(s.segments);first=52+32*n
        for a in s.starts():symbols+=struct.pack("<IIIBBH",len(names),a,0,0x12,0,0xFFF1);names+=b"FUN_%08x\0"%a
        for x in s.segments:
            a,size,p=x;heads+=struct.pack("<8I",1,first+len(body),a,a,size,size,5 if x in s.code else 4 if 0x3F400000<=a<0x3F800000 else 6,4);body+=s.data[p:p+size]
        at=[first+len(body)]
        for b in(symbols,names,text):at.append(at[-1]+len(b))
        table=bytes(40)+b"".join(struct.pack("<10I",*x) for x in((1,2,0,0,at[0],len(symbols),2,1,4,16),(9,3,0,0,at[1],len(names),0,0,1,0),(17,3,0,0,at[2],len(text),0,0,1,0)))
        head=b"\x7fELF\x01\x01\x01"+bytes(9)+struct.pack("<HHIIIIIHHHHHH",2,94,1,s.entry,52,at[3],0x300,52,32,n,40,4,3)
        return head+heads+body+symbols+names+text+table

def partitions(flash):
    r=[]
    for p in range(0x8000,0x8C00,32):
        if flash[p:p+2]!=b"\xaa\x50":break
        kind,sub,start,size=struct.unpack_from("<BBII",flash,p+2);r.append(dict(label=flash[p+12:p+28].split(b"\0")[0].decode(errors="replace"),type=kind,subtype=sub,address=start,size=size))
    return r

class Upload:
    """image: program of Venta, partitions: memory layout or None, wifi: True/False/None, report: text"""
    def __init__(s,path):
        s.partitions=s.wifi=None;s.report="";s.size=None;s.others=0;manifest={};data=path.read_bytes()
        if data[:2]==b"PK":
            try:z=zipfile.ZipFile(io.BytesIO(data))
            except zipfile.BadZipFile:raise Problem("damaged")
            with z:
                files=[i for i in z.infolist() if not i.is_dir()]
                if any(i.file_size>0x2000000 for i in files):raise Problem("not_esp32")
                images=[i for i in files if i.filename.lower().endswith(".bin")]
                if not images:raise Problem("not_esp32")
                data=s.unpack(z,max(images,key=lambda i:i.file_size))
                for i in files:
                    n=Path(i.filename).name.lower()
                    if n=="report.md":s.report=s.unpack(z,i).decode(errors="replace")
                    if n=="manifest.json":
                        try:manifest=json.loads(s.unpack(z,i))
                        except ValueError:raise Problem("damaged")
        if not isinstance(manifest,dict):manifest={}
        want=manifest.get("sha256")
        if isinstance(want,str) and len(want)==64 and manifest.get("schema","").startswith("venta-diagnostic") and hashlib.sha256(data).hexdigest()!=want.lower():raise Problem("damaged")
        if len(data)>=0x100000 and data[0x8000:0x8002]==b"\xaa\x50":
            s.partitions=partitions(data);s.size=len(data);s.wifi=any(data[p["address"]:p["address"]+p["size"]].strip(b"\xff") for p in s.partitions if p["type"]==1 and p["subtype"]==2)
            marked={p.get("address") for p in manifest.get("partitions") or [] if isinstance(p,dict) and p.get("original") is True};found=[]
            for p in s.partitions:
                if p["type"]:continue
                try:i=Image(data[p["address"]:p["address"]+p["size"]])
                except Problem:continue
                if not i.name.startswith(OWN):found.append((p["address"] not in marked,p["address"],i))
            if not found:raise Problem("no_program")
            s.image=min(found,key=lambda x:x[:2])[2];s.others=len(found)-1
        else:
            s.image=Image(data)
            if s.image.name.startswith(OWN):raise Problem("no_program")
    @staticmethod
    def unpack(z,i):
        try:return z.read(i)
        except (zipfile.BadZipFile,zlib.error,RuntimeError,NotImplementedError):raise Problem("damaged") # also: encrypted
    def model(s): # as the owner typed it into the diagnostic firmware
        m=re.search(r"^- Model on the label: *([\w][\w ./+-]{0,38})",s.report,re.M);return m[1].strip() if m else ""
    def same_layout(s):
        return None if s.partitions is None else [(p["label"],p["address"],p["size"]) for p in s.partitions]==LAYOUT

KNOWN=Path(__file__).with_name("ah510.txt")
def known():return {b[i:i+4] for b in [base64.b64decode(KNOWN.read_text())] for i in range(0,len(b),4)}
