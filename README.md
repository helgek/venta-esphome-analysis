# Analyse my Venta device

[Deutsch](README.de.md)

A prepared workplace for owners of a Venta device that the [Venta ESPHome Firmware](https://github.com/helgek/venta-esphome) does not support yet. You analyse it yourself with Claude, or ask the maintainer for help. Your copy has to be **private**: the program belongs to Venta and must not be published.

## 1. Create your private copy

1. Sign in to GitHub. At the top of this page choose **Use this template > Create a new repository**.
2. Choose **Private**, then **Create repository**.
3. If you do not want to show your e-mail address to people you invite: switch on **Keep my email addresses private** in your [e-mail settings](https://github.com/settings/emails) before you upload anything.
4. In your copy open the folder `input`, choose **Add file > Upload files**, and add two files from the web page of your device:
   - **Backup: program only** (`venta-original-app.zip`)
   - the **technical report**, the downloaded text file

**Never upload a complete backup**, not even here. It can contain your Wi-Fi password, and uploaded files stay in the history. Keep it at home for restoring your device. After each upload GitHub checks this and sends you a message if something is wrong.

## 2. Analyse with Claude

Needs a paid Claude plan with Claude Code (as of December 2026: Pro, Max, Ultra or Team). The program is sent to Claude for the analysis.

1. Open [claude.ai/code](https://claude.ai/code), connect GitHub and [install the Claude app](https://github.com/apps/claude/installations/new) for your private copy only.
2. [Open the prepared task](https://claude.ai/code?prompt=Read%20CLAUDE.md%20and%20analyse%20my%20device.%20Fill%20in%20findings/DEVICE.md%20and%20tell%20me%20at%20the%20end%20what%20is%20certain%2C%20what%20is%20open%20and%20what%20I%20can%20do%20next.), choose your copy as the repository and send it.
3. Answer questions if there are any. The result is in `findings/DEVICE.md`.

Nothing is installed or changed on your device by this.

## 3. Share your results

Open a [device report](https://github.com/helgek/venta-esphome/issues/new/choose) and paste the content of `findings/DEVICE.md`. Leave out program files, serial number, hardware address (MAC) and Wi-Fi names.

## Ask for help privately

Works without Claude, after step 1:

1. In your private copy open **Settings > Collaborators > Add people** and invite **helgek**.
2. Open a [device report](https://github.com/helgek/venta-esphome/issues/new/choose) and tick that you have sent an invitation. Do not write anything private there.
3. We then talk in the **Issues** of your private copy. Only you and the people you invited can read them.

Good to know: GitHub gives an invited person the right to read **and change** this repository; it cannot be limited to reading. So use this copy for nothing else. You can remove the person at any time, but a copy they already downloaded stays with them. This is a hobby project: an answer can take a while and support for your model is not promised.

Whether you may analyse the program or pass it on depends on the law in your country. If you are unsure, share only the findings.

---

Licence of the tools and texts: GPL-3.0. This project is not connected to Venta.
