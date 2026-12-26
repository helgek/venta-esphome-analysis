# Mein Venta-Gerät analysieren

[English](README.md)

Ein vorbereiteter Arbeitsplatz für alle, deren Venta-Gerät die [Venta ESPHome Firmware](https://github.com/helgek/venta-esphome) noch nicht unterstützt. Du analysierst es selbst mit Claude oder bittest den Maintainer um Hilfe. Deine Kopie muss **privat** sein: Das Programm gehört Venta und darf nicht veröffentlicht werden.

## 1. Private Kopie anlegen

1. Bei GitHub anmelden und oben auf dieser Seite **Use this template > Create a new repository** wählen.
2. **Private** auswählen, dann **Create repository**.
3. Wenn eingeladene Personen deine E-Mail-Adresse nicht sehen sollen: Schalte in deinen [E-Mail-Einstellungen](https://github.com/settings/emails) **Keep my email addresses private** ein, bevor du etwas hochlädst.
4. In deiner Kopie den Ordner `input` öffnen, **Add file > Upload files** wählen und zwei Dateien von der Weboberfläche deines Geräts hinzufügen:
   - **Sicherung: nur das Programm** (`venta-original-app.zip`)
   - den **technischen Bericht**, die heruntergeladene Textdatei

**Lade nie eine vollständige Sicherung hoch**, auch nicht hier. Sie kann dein WLAN-Passwort enthalten, und hochgeladene Dateien bleiben im Verlauf. Bewahre sie zu Hause auf, um dein Gerät wiederherzustellen. GitHub prüft das nach jedem Hochladen und schickt dir eine Nachricht, wenn etwas nicht stimmt.

## 2. Mit Claude analysieren

Dafür brauchst du einen bezahlten Claude-Tarif mit Claude Code (Stand Dezember 2026: Pro, Max, Ultra oder Team). Das Programm wird für die Analyse an Claude übertragen.

1. [claude.ai/code](https://claude.ai/code) öffnen, GitHub verbinden und die [Claude-App installieren](https://github.com/apps/claude/installations/new), nur für deine private Kopie.
2. [Die vorbereitete Aufgabe öffnen](https://claude.ai/code?prompt=Lies%20CLAUDE.md%20und%20analysiere%20mein%20Ger%C3%A4t.%20F%C3%BClle%20findings/DEVICE.md%20aus%20und%20sag%20mir%20am%20Ende%20auf%20Deutsch%2C%20was%20sicher%20ist%2C%20was%20offen%20ist%20und%20was%20ich%20als%20N%C3%A4chstes%20tun%20kann.), deine Kopie als Repository auswählen und abschicken.
3. Rückfragen beantworten, falls welche kommen. Das Ergebnis steht in `findings/DEVICE.md`.

An deinem Gerät wird dabei nichts installiert oder verändert.

## 3. Ergebnisse teilen

Öffne eine [Gerätemeldung](https://github.com/helgek/venta-esphome/issues/new/choose) und füge den Inhalt von `findings/DEVICE.md` ein. Lass Programmdateien, Seriennummer, Hardware-Adresse (MAC) und WLAN-Namen weg.

## Privat um Hilfe bitten

Geht auch ohne Claude, nach Schritt 1:

1. In deiner privaten Kopie **Settings > Collaborators > Add people** öffnen und **helgek** einladen.
2. Eine [Gerätemeldung](https://github.com/helgek/venta-esphome/issues/new/choose) öffnen und ankreuzen, dass du eine Einladung geschickt hast. Schreib dort nichts Privates hinein.
3. Danach sprechen wir in den **Issues** deiner privaten Kopie. Nur du und die von dir Eingeladenen können sie lesen.

Gut zu wissen: GitHub gibt Eingeladenen das Recht, dieses Repository zu lesen **und zu ändern**; auf Lesen beschränken lässt es sich nicht. Nutze die Kopie deshalb für nichts anderes. Du kannst die Person jederzeit wieder entfernen, eine bereits heruntergeladene Kopie bleibt aber bei ihr. Dies ist ein Hobbyprojekt: Eine Antwort kann dauern, und Unterstützung für dein Modell ist nicht versprochen.

Ob du das Programm analysieren oder weitergeben darfst, hängt vom Recht in deinem Land ab. Wenn du unsicher bist, teile nur die Ergebnisse.

---

Lizenz der Werkzeuge und Texte: GPL-3.0. Dieses Projekt steht in keiner Verbindung zu Venta.
