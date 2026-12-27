# Analyse my Venta device

[Deutsch](README.de.md)

For a Venta device that the [Venta ESPHome Firmware](https://github.com/helgek/venta-esphome) does not support yet. You upload the backup of your device, GitHub does the rest.

## 1. Create your private repository

**[Create it now](https://github.com/new?template_owner=helgek&template_name=venta-esphome-analysis&name=my-venta&visibility=private)**, everything is filled in already. Press **Create repository** at the bottom. It has to stay **private**: the program belongs to Venta.

## 2. Upload the backup

**[Open the upload in your repository](../../upload/main/input)**, drag the ZIP file from your device into it and press **Commit changes**. Do not unpack the file.

| File | |
|---|---|
| `venta-backup-without-wifi.zip` | **recommended**, all that is needed |
| `venta-backup-with-wifi.zip` | works too, but anyone you invite can then read your Wi-Fi password. Uploaded files stay in the history. |

## 3. Wait for the result

After about three minutes the result is in the **[Issues](../../issues)** of your repository. It says how similar your device is to the AH510 and how to go on: ask for help, or go deeper with Claude. Nothing is changed on your device.

---

## Ask for help privately

The buttons for this are in the result:

1. **Invite helgek.** GitHub always gives an invited person the right to read **and change** the repository. You can remove the person at any time, but not a copy they already downloaded.
2. **Report the device.** The facts are filled in already. This report is public, so do not add anything private.

After that we talk in the Issues of your repository, without exchanging e-mail addresses or phone numbers. If you do not want invited people to see your e-mail address, switch on **Keep my email addresses private** in your [e-mail settings](https://github.com/settings/emails) before you upload. This is a hobby project: an answer can take a while, and support for your model is not promised.

## What runs here?

The workflow [analyse.yml](.github/workflows/analyse.yml) cuts the program out of the backup and translates it back with [Ghidra](https://github.com/NationalSecurityAgency/ghidra). `findings/` holds the facts in our own words. `analysis/` and `input/` hold the program of Venta: never publish them. Whether you may analyse a program or pass it on depends on the law in your country.

If no result appears, look under [Actions](../../actions) and start **Analyse** there again.

Licence of the tools and texts: GPL-3.0. This project is not connected to Venta.
