#!/usr/bin/env python3
"""Analyses the uploaded backup with Ghidra and writes the results. GitHub runs this after every upload.

  tools/analyse.py --ghidra <folder of Ghidra>

findings/  facts in own words, may be published:  DEVICE.md, device.json
analysis/  program of Venta, never publish it:    program.c, new-functions.txt, new-texts.txt
work/      message.md, the text of the issue that tells the owner the result"""
import argparse,base64,collections,hashlib,json,os,re,subprocess,sys,tempfile
from pathlib import Path
from urllib.parse import quote,urlencode
sys.dont_write_bytecode=True;sys.path.insert(0,str(Path(__file__).parent))
from image import AH510,Problem,Upload,known
ROOT=Path(__file__).resolve().parents[1];PROJECT="https://github.com/helgek/venta-esphome";MARK="<!-- automatic: delete this line once you edit the file, then it is no longer replaced -->"
# Connections of the AH510, see docs/HARDWARE.md of the project: pin -> (direction, function)
PINS={27:("out","fan on or off"),32:("out","next fan speed"),23:("in","fan is running"),19:("in","fan speed 1"),18:("in","fan speed 2"),17:("in","fan speed 3"),13:("in","water is missing"),35:("in","housing is open"),34:("in","key was touched"),4:("out","display light, running"),12:("out","display light, standby")}
SPARE={21:"I²C data",22:"I²C clock",25:"second bus",26:"second bus",33:"set up, use not known",36:"detects the board",2:"set up, use not known"}
FAN=(27,32,23,19,18,17,13,35);BUS={0x38:"display and keys",0x70:"humidity and temperature"}
USABLE=set(range(40))-{6,7,8,9,10,11,20,24,28,29,30,31}
SAY={
 "public":("Dieses Repository ist öffentlich. Lösche es bitte sofort (Settings, ganz unten) und lege es als **privates** Repository neu an. Das Programm gehört Venta und darf nicht öffentlich sein.","This repository is public. Please delete it now (Settings, at the bottom) and create it again as a **private** one. The program belongs to Venta and must not be public."),
 "not_esp32":("Die Datei enthält kein Programm für einen ESP32. Lade bitte die ZIP-Datei hoch, die dir das Gerät angeboten hat, ohne sie zu entpacken.","The file holds no program for an ESP32. Please upload the ZIP file from your device without unpacking it."),
 "damaged":("Die Datei ist beschädigt oder unvollständig. Lade sie bitte noch einmal vom Gerät herunter und dann hier hoch.","The file is damaged or incomplete. Please download it from the device again and upload it here."),
 "no_program":("In der Sicherung ist keine vollständige Venta Original Firmware enthalten. Lass das Gerät, wie es ist, und [bitte um Hilfe](https://github.com/helgek/venta-esphome/issues/new?template=1-device.yml), bevor du etwas anderes versuchst.","The backup does not contain a complete Venta Original Firmware. Leave the device as it is and [ask for help](https://github.com/helgek/venta-esphome/issues/new?template=1-device.yml) before you try anything else."),
 "ghidra":("Ghidra konnte das Programm nicht auswerten. Bitte um Hilfe, dann sehen wir es uns an.","Ghidra could not analyse the program. Please ask for help, then we will look at it.")}
RESULT={
 "supported":("Das ist genau das Programm des AH510. Dein Gerät wird wahrscheinlich schon unterstützt.","This is exactly the program of the AH510. Your device is probably supported already."),
 "existing":("Alles ist angeschlossen wie beim AH510. **Vorschlag: die bestehende Venta ESPHome Firmware erweitern.**","Everything is connected as in the AH510. **Proposal: extend the existing Venta ESPHome Firmware.**"),
 "extend":("Lüfter und Display arbeiten nach demselben Prinzip wie beim AH510, es gibt aber Unterschiede bei den Anschlüssen. **Vorschlag: die bestehende Venta ESPHome Firmware um diese Unterschiede erweitern.**","Fan and display work on the same principle as in the AH510, but some connections differ. **Proposal: extend the existing Venta ESPHome Firmware by these differences.**"),
 "separate":("Lüfter oder Display werden anders gesteuert als beim AH510. **Vorschlag: eine eigene Firmware für dieses Modell, die passende Teile übernimmt.**","Fan or display are controlled differently from the AH510. **Proposal: a separate firmware for this model that reuses the parts that fit.**"),
 "open":("Die Anschlüsse ließen sich nicht automatisch erkennen. Das Programm muss jemand genauer ansehen.","The connections could not be recognised automatically. Somebody has to look at the program more closely.")}

def ghidra(home,image,out):
    with tempfile.TemporaryDirectory() as t:
        (Path(t)/"program.elf").write_bytes(image.elf())
        r=subprocess.run([Path(home)/"support/analyzeHeadless",t,"venta","-import",Path(t)/"program.elf","-scriptPath",ROOT/"tools/ghidra","-postScript","ExportProgram.java",out],capture_output=True,text=True)
    if r.returncode or not out.exists() or out.stat().st_size<10000:print(r.stdout[-3000:],r.stderr[-3000:],file=sys.stderr);raise Problem("ghidra")

def functions(text):
    r={}
    for part in re.split(r"^//// ",text,flags=re.M)[1:]:
        a,body=part.split("\n",1);r[int(a,16)]=body
    return r
CALL=re.compile(r"(?:\(\*\(code \*\)PTR_)?\bFUN_([0-9a-f]{8})(?:_[0-9a-f]{8}\))?\(")
def arguments(t,p): # numbers in the call that opens at p, None for everything else
    depth=1;begin=p;r=[];quoted=None
    while depth and p<len(t):
        c=t[p]
        if quoted:
            if c=="\\":p+=1
            elif c==quoted:quoted=None
        elif c in "\"'":quoted=c
        elif c in "([":depth+=1
        elif c in ")]":depth-=1
        if not quoted and (depth==0 or c=="," and depth==1):r.append(t[begin:p].strip());begin=p+1
        p+=1
    return [int(x,0) if re.fullmatch(r"0x[0-9a-f]+|\d+",x) else None for x in r]
def calls(body):
    r=collections.defaultdict(list)
    for a,b in body.items():
        for m in CALL.finditer(b,max(b.find("{"),0)):r[int(m[1],16)].append((a,arguments(b,m.end())))
    return r

def connections(c):
    """Arduino programs name the pin first: pinMode(pin,mode), digitalWrite(pin,0/1), digitalRead(pin)."""
    first={t:[(f,a) for f,a in v if a and a[0] is not None] for t,v in c.items()};found={}
    def best(name,test,least):
        fit=[(len({a[0] for f,a in v}),len(v),t) for t,v in first.items() if t not in found.values() and v and all(a[0] in USABLE and test(a) for f,a in v)]
        fit=[x for x in fit if x[0]>=least]
        if fit:found[name]=max(fit)[2]
    best("pinMode",lambda a:len(a)<2 or a[1] is None or a[1] in(1,2,3,5,9),6)
    if "pinMode" not in found:return found,{},{},None,first
    modes=collections.defaultdict(set)
    for f,a in first[found["pinMode"]]:
        modes[a[0]]|={a[1]} if len(a)>1 and a[1] is not None else set()
    declared=set(modes);inputs={p for p,m in modes.items() if m-{2,3}};outputs={p for p,m in modes.items() if m&{2,3} or not m}
    best("digitalWrite",lambda a:a[0] in declared&outputs and (len(a)<2 or a[1] in(0,1,None)) and len(a)<3,2)
    best("digitalRead",lambda a:a[0] in declared&inputs and len(a)==1,2)
    setup=collections.Counter(f for f,a in first[found["pinMode"]]).most_common(1)[0][0]
    light=[(len(v),t) for t,v in first.items() if t not in found.values() and all(f==setup and len(a)==2 and a[0] in outputs and a[1] is not None and a[1]<16 for f,a in v) and v]
    if light:found["ledcAttachPin"]=max(light)[1]
    use=collections.defaultdict(set)
    for name,word in(("digitalWrite","switched"),("digitalRead","read"),("ledcAttachPin","dimmed")):
        for f,a in first.get(found.get(name),[]):use[a[0]].add(word)
    who=collections.defaultdict(set)
    for name in("digitalWrite","digitalRead"):
        for f,a in first.get(found.get(name),[]):who[f].add((name,a[0]))
    fan=max((f for f,v in who.items() if len({n for n,p in v})==2),key=lambda f:len(who[f]),default=None)
    return found,{p:("out" if p in outputs and p not in inputs else "in" if p not in outputs else "both") for p in declared},use,(fan,{p for n,p in who[fan]}) if fan else None,first
def addresses(first): # functions whose first argument is always an I²C address, at least once that of a known part
    r=set()
    for v in first.values():
        k={a[0] for f,a in v}
        if len(v)>=2 and k&set(BUS) and len(k)<=6 and all(8<=x<0x78 for x in k) and not k&{0x40,0x50,0x60}>{0x40}:r|=k
    return r

def judge(image,pins,bus,fan):
    if image.sha==AH510:return "supported"
    if not pins or not fan:return "open"
    same=lambda p:pins.get(p)==PINS[p][0];out=sum(pins.get(p)=="out" for p in fan[1])
    if out!=2 or len(fan[1])!=len(FAN) or 0x38 not in bus:return "separate" # another kind of fan board or display
    return "existing" if all(same(p) for p in PINS) and set(pins)<=set(PINS)|set(SPARE) and bus==set(BUS) else "extend"

def texts(image):
    return {image.data[m.start():m.end()].decode() for a,n,p in image.segments if 0x3F400000<=a<0x3F800000 for m in re.finditer(rb"[\x20-\x7e]{4,}",image.data[p:p+n].join([b"\0"*p,b""]))}
short=lambda t:hashlib.sha256(t.encode()).digest()[:4]
def known_texts():
    b=base64.b64decode((ROOT/"tools/ah510-texts.txt").read_text());return {b[i:i+4] for i in range(0,len(b),4)}

def table(upload,pins,use,fan,bus,share,result,control):
    i=upload.image;yes=lambda v:"not in the file" if v is None else "yes" if v else "**no**";w=lambda p:", ".join(sorted(use.get(p,())))or"set up"
    r=[MARK,"# Findings","","Read from the program by a tool, not checked on the device. **Before anything is switched, the fan and its protection have to be confirmed.** Mark each line as certain, likely or open and name the source.","",
     "## Proposal","",RESULT[result][1].replace("**",""),"","## Device","","| | Value |","|---|---|",f"| Model on the label | {upload.model() or 'please add'} |","| Version of the Venta Original Firmware | please add |",
     f"| Chip | {i.chip} |",f"| Flash | {upload.size//0x100000} MB |" if upload.size else "| Flash | not in the file |",f"| Memory layout same as AH510 | {yes(upload.same_layout())} |",f"| SHA-256 of the program | `{i.sha}` |",f"| Functions also found in the AH510 | {share:.0%} |",f"| Function that controls the fan | {control} |","",
     "## Pins","","| Pin | Direction | Use in the program | In the AH510 | |","|---|---|---|---|---|"]
    for p in sorted(set(pins)|set(PINS) if pins else ()):
        ref=PINS.get(p);here=pins.get(p);r.append(f"| GPIO{p} | {here or '-'} | {w(p) if here else 'not found'}{', in the function of the fan' if fan and p in fan[1] else ''} | {ref[1]+' ('+ref[0]+')' if ref else SPARE.get(p,'not used')} | {'same' if ref and here==ref[0] else 'as AH510' if not ref and p in SPARE else '**different**' if ref else '**additional**'} |")
    r+=["","## I²C","","| Address | In the AH510 |","|---|---|"]+[f"| {a:#04x} | {BUS.get(a,'**additional**')} |" for a in sorted(bus)]
    r+=[f"| {a:#04x} | {n}, **not found here** |" for a,n in BUS.items() if a not in bus]
    r+=["","## Protection of the fan","","open: When does the program stop the fan, how fast, and what does it need to start again?","","## Additional functions","","open: for example air purifier, UV light, second motor","","## Open questions, and how to answer them safely","",""]
    return "\n".join(r)

def summary(upload,pins,bus,share,result,control): # short facts for the device report
    odd=[f"GPIO{p} {pins.get(p,'not found')}" for p in (sorted(set(pins)|set(PINS)) if pins else ()) if (pins.get(p)!=PINS[p][0] if p in PINS else p not in SPARE)]
    yes={None:"not in the file",True:"yes",False:"no"}
    return "\n".join([f"Proposal: {result}",f"Chip: {upload.image.chip}",f"Flash: {upload.size//0x100000 if upload.size else '?'} MB",f"Memory layout same as AH510: {yes[upload.same_layout()]}",f"Program: {upload.image.sha}",f"Functions also found in the AH510: {share:.0%}",f"Function that controls the fan: {control}",f"Pins different from the AH510: {', '.join(odd) or ('none' if pins else 'not recognised')}",f"I2C: {', '.join(f'{a:#04x}' for a in sorted(bus)) or 'not found'}"])

def message(result,upload,repo,facts):
    home=f"https://github.com/{repo}";report=f"{PROJECT}/issues/new?"+urlencode({"template":"1-device.yml","model":upload.model(),"findings":facts},quote_via=quote)
    claude="https://claude.ai/code?prompt="+quote("Read CLAUDE.md and complete findings/DEVICE.md for my device. Tell me at the end what is certain, what is open and what I can do next.")
    def part(n):
        t=lambda *x:x[n];r=["## "+t("Ergebnis","Result"),"",RESULT[result][n],""]
        if upload.wifi:r+=[t("> **Achtung:** Diese Sicherung enthält WLAN-Daten. Wen du hierher einlädst, der kann dein WLAN-Passwort lesen, auch wenn du die Datei vorher löschst.","> **Careful:** This backup contains Wi-Fi data. Anyone you invite here can read your Wi-Fi password, even if you delete the file first."),""]
        if result=="supported":r+=[t("**Weiter:** ","**Next:** ")+f"[{t('Venta ESPHome Firmware installieren','Install the Venta ESPHome Firmware')}](https://helgek.github.io/venta-esphome/setup.html)",""]
        r+=["**"+t("Wähle, wie es weitergeht:","Choose how to go on:")+"**" if result!="supported" else t("Steht auf deinem Typenschild ein anderes Modell als AH510?","Does your label show a model other than AH510?"),"",
         "1. "+t(f"**Um Hilfe bitten:** [helgek einladen]({home}/settings/access) („Add people“) und [das Gerät melden]({report}). Danach sprechen wir hier weiter.",f"**Ask for help:** [invite helgek]({home}/settings/access) (“Add people”) and [report the device]({report}). After that we go on talking here."),
         "2. "+t(f"**Selbst vertiefen mit Claude:** [Aufgabe öffnen]({claude}), dieses Repository wählen, absenden. Das braucht einen bezahlten Claude-Tarif, und das Programm wird dafür an Claude übertragen.",f"**Go deeper yourself with Claude:** [open the task]({claude}), choose this repository, send. This needs a paid Claude plan, and the program is sent to Claude for it."),"",
         f"[{t('Alle Einzelheiten','All details')}]({home}/blob/main/findings/DEVICE.md)",""]
        return r
    return "\n".join(part(0)+["---",""]+part(1))
def failure(code):
    de,en=SAY[code];return f"## Das hat nicht geklappt\n\n{de}\n\n---\n\n## That did not work\n\n{en}\n"

def run(upload,program,repo):
    i=upload.image;text=program.read_text();body=functions(text);c=calls(body);found,pins,use,fan,first=connections(c);bus=addresses(first);result=judge(i,pins,bus,fan)
    if result=="open":pins,use,bus={},{},set() # rather nothing than a guess
    prints=i.prints();ref=known();fresh=[a for a,x in prints.items() if x not in ref];share=1-len(fresh)/max(len(prints),1)
    control="not recognised" if result=="open" or not fan else "differs from the AH510" if fan[0] in fresh or fan[0] not in prints else "same as in the AH510"
    names={v:k for k,v in found.items()}
    if fan:names[fan[0]]="fan_control"
    for a,n in names.items():text=text.replace(f"FUN_{a:08x}",n)
    program.write_text(text)
    ways=ROOT/"analysis";ways.joinpath("new-functions.txt").write_text("Functions that the AH510 does not have, longest first. Look them up in program.c.\n\n"+"\n".join(f"0x{a:08x}  {len(body[a])}" for a in sorted((a for a in fresh if a in body),key=lambda a:-len(body[a])))+"\n")
    ways.joinpath("new-texts.txt").write_text("Texts in the program that the AH510 does not have.\n\n"+"\n".join(sorted(t for t in texts(i) if short(t) not in known_texts()))+"\n")
    out=ROOT/"findings";out.mkdir(exist_ok=True);facts=table(upload,pins,use,fan,bus,share,result,control);doc=out/"DEVICE.md"
    if not doc.exists() or doc.read_text().startswith(MARK):doc.write_text(facts)
    (out/"device.json").write_text(json.dumps({"schema":"venta-device-v1","result":result,"model":upload.model(),"chip":i.chip,"flash_bytes":upload.size,"program_sha256":i.sha,"same_layout_as_ah510":upload.same_layout(),"partitions":upload.partitions,"functions_shared_with_ah510":round(share,3),"fan_control":control,"pins":{str(p):{"direction":pins[p],"use":sorted(use.get(p,())),"fan":bool(fan and p in fan[1]),"same_as_ah510":p in PINS and PINS[p][0]==pins[p]} for p in sorted(pins)},"i2c":[f"{a:#04x}" for a in sorted(bus)],"confirmed_on_device":False},indent=1)+"\n")
    return result,message(result,upload,repo,summary(upload,pins,bus,share,result,control))

def main():
    p=argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter);p.add_argument("--ghidra",required=True);p.add_argument("--file",type=Path);a=p.parse_args()
    work=ROOT/"work";work.mkdir(exist_ok=True);repo=os.environ.get("GITHUB_REPOSITORY","OWNER/REPOSITORY");upload=None
    try:
        files=[a.file] if a.file else [f for d in(ROOT/"input",ROOT) if d.is_dir() for f in sorted(d.iterdir()) if f.suffix.lower() in(".zip",".bin")]
        if not files:print("Nothing uploaded yet.");return
        if os.environ.get("PRIVATE")=="false":raise Problem("public")
        problems=[]
        for f in files: # a complete copy tells more than the program alone
            try:
                u=Upload(f)
                if upload is None or upload.partitions is None and u.partitions:upload=u
            except Problem as e:problems.append(e)
        if not upload:raise problems[0]
        if upload.image.chip!="ESP32":raise Problem("not_esp32")
        program=ROOT/"analysis/program.c";program.parent.mkdir(exist_ok=True);program.unlink(missing_ok=True);ghidra(a.ghidra,upload.image,program)
        result,text=run(upload,program,repo);print("Result:",result)
    except Problem as e:
        text=failure(str(e));print("Stopped:",e)
    (work/"message.md").write_text(text)
if __name__=="__main__":main()
