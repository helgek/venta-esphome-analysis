# Mein Venta-Gerät analysieren

[English](README.md)

Für ein Venta-Gerät, das die [Venta ESPHome Firmware](https://github.com/helgek/venta-esphome) noch nicht unterstützt. Du lädst die Sicherung deines Geräts hoch, den Rest erledigt GitHub.

## 1. Privates Repository anlegen

**[Jetzt anlegen](https://github.com/new?template_owner=helgek&template_name=venta-esphome-analysis&name=my-venta&visibility=private)**, alles ist schon ausgefüllt. Drücke unten auf **Create repository**. Es muss **privat** bleiben, denn das Programm gehört Venta.

## 2. Sicherung hochladen

**[Hochladen in deinem Repository öffnen](../../upload/main/input)**, die ZIP-Datei von deinem Gerät hineinziehen und **Commit changes** drücken. Entpacke die Datei nicht.

| Datei | |
|---|---|
| `venta-backup-without-wifi.zip` | **empfohlen**, enthält alles Nötige |
| `venta-backup-with-wifi.zip` | geht auch, aber wen du einlädst, der kann dann dein WLAN-Passwort lesen. Hochgeladene Dateien bleiben im Verlauf. |

## 3. Auf das Ergebnis warten

Nach etwa drei Minuten steht das Ergebnis unter **[Issues](../../issues)** in deinem Repository. Es sagt, wie ähnlich dein Gerät dem AH510 ist und wie es weitergeht: um Hilfe bitten oder mit Claude vertiefen. An deinem Gerät wird nichts verändert.

---

## Privat um Hilfe bitten

Die Links dafür stehen im Ergebnis:

1. **helgek einladen.** GitHub gibt eingeladenen Personen immer das Recht, das Repository zu lesen **und zu ändern**. Du kannst die Person jederzeit entfernen, aber nicht eine Kopie, die sie schon heruntergeladen hat.
2. **Gerät melden.** Die Fakten sind schon ausgefüllt. Diese Meldung ist öffentlich, ergänze also nichts Privates.

Danach sprechen wir in den Issues deines Repositorys, ohne E-Mail-Adressen oder Telefonnummern auszutauschen. Sollen Eingeladene deine E-Mail-Adresse nicht sehen, schalte vor dem Hochladen in deinen [E-Mail-Einstellungen](https://github.com/settings/emails) **Keep my email addresses private** ein. Das ist ein Hobbyprojekt: Eine Antwort kann dauern, und Unterstützung für dein Modell ist nicht versprochen.

## Was läuft hier ab?

Der Ablauf [analyse.yml](.github/workflows/analyse.yml) schneidet das Programm aus der Sicherung heraus und übersetzt es mit [Ghidra](https://github.com/NationalSecurityAgency/ghidra) zurück. In `findings/` stehen die Fakten in eigenen Worten. `analysis/` und `input/` enthalten das Programm von Venta: Veröffentliche sie nie. Ob du ein Programm analysieren oder weitergeben darfst, hängt vom Recht in deinem Land ab.

Erscheint kein Ergebnis, sieh unter [Actions](../../actions) nach und starte **Analyse** dort noch einmal.

Lizenz der Werkzeuge und Texte: GPL-3.0. Dieses Projekt ist nicht mit Venta verbunden.
