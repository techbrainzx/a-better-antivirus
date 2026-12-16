**Note:** ABA's GitHub page was suspended for a while. It's back now, but it will take a few days to bring everything here up to date. The latest version is always at [abetterantivirus.com](https://abetterantivirus.com).

<div align="center">

# A Better Antivirus

**Detect and freeze infostealers in the act.**

ABA plants fake logins and wallets, then freezes any program that opens them.<br>
Windows, macOS and Linux.

<img src="docs/downloads.svg" alt="50,000+ downloads">

**[Download ABA](https://abetterantivirus.com/download/)** · [abetterantivirus.com](https://abetterantivirus.com) · [Discord](https://discord.gg/9SBt5BvGjh)

<img src="docs/catch.webp" alt="ABA froze NitroGen-Free.exe the moment it opened the Discord login bait, and cut its internet" width="560">

</div>

**Keep Defender. Add ABA.** Antivirus tries to stop malware before it runs. ABA is the tripwire for what gets past it. [Watch it catch a real stealer.](https://abetterantivirus.com)

## How it works

1. **ABA plants fake logins.** Decoys sit alongside your real passwords and wallets: Discord, Telegram, Steam, browser logins and cookies, MetaMask, Exodus, Electrum, Atomic Wallet, recovery phrases, 2FA backup codes, SSH and developer keys, and more.
2. **A stealer reaches for one.** It opens the bait, looking for your login.
3. **Frozen.** ABA freezes it at first touch and cuts its internet. You decide whether to end it or let it run.

The apps you use are recognised and left alone, so they don't set off the traps.

## When something is caught

A popup names the program and the bait it opened, and asks what to do:

- **Kill it** ends it for good and keeps the evidence.
- **Unfreeze once** lets it run again, without trusting it.
- **It's mine** lets it go and remembers it.
- **Not mine** ends it, blocks it for good and quarantines it.

The report tells the whole story: what it read, where it sent, how it got in, and what to do now.

- **Shut the thief's webhook down.** One click deletes the stealer's Discord webhook.
- **It came back.** Shows what would start a caught program again, and switches it off.
- **The command you were given.** If a web page had you run a command, the catch shows it.
- **Fingerprints and VirusTotal.** Check a file's hash against VirusTotal.
- **Phone alerts.** ntfy, Discord, Pushover or email, also if ABA is stopped.
- **Cut the internet.** One button takes the computer offline. Alerts still get out.
- **Ransomware undo** (Windows, macOS). Changed files put back from the system's copies.
- **I think I got hacked.** What to change first, in order, with QR codes for your phone.

## The app

<img src="docs/history.webp" alt="ABA's History screen: every catch, with what the program did before it was caught" width="800">

- **Home:** your protection at a glance, and the safe test: watch ABA catch a harmless test program.
- **History:** every catch, with what the program did before it was caught.
- **Baits:** fake logins, wallets and keys where stealers look. All armed.
- **Trusted:** your apps are recognised and left alone. Take any approval back in one click.
- **Network:** see what every program sends, and where. Block sites and addresses.
- **Startup:** everything that starts with your computer, in plain words. Switch off what doesn't belong.
- **Clean up:** turns down the data your system sends its makers. On Windows, junk apps go too. Undo anything.
- **Vault (preview):** private files and notes, encrypted on your computer.
- **Settings:** protection, NetShield, phone alerts, updates and display.

The tray icon in the taskbar or menu bar has your status and quick switches. Streamer mode keeps your name and bait places off a stream. Light and dark, several colour themes, in English, Spanish, Portuguese (Brazil), French, German, Russian, Ukrainian, Turkish and Polish.

<img src="docs/network.webp" alt="ABA's Network screen: what every program sends, and where" width="800">

## NetShield

Scam, malware and phishing sites blocked in every app. Name lookups go through ABA's service, which blocks the sites on the lists you pick and passes everything else to your usual DNS servers. Your internet keeps working if ABA stops.

## More traps

- **Real passwords guarded.** Unknown programs reading your real passwords get frozen.
- **Clipboard swaps caught.** ABA plants a wallet address. Whoever swaps it is frozen, and the swap is undone before you paste.
- **Hidden miners caught.** A fake mining pool freezes miners that log in.
- **A fake profile in your browser.** Only code hiding in Chrome, Edge or Brave opens it.
- **Forced browser add-on.** An alert when a program forces an add-on onto your browser.
- **Hidden-desktop trap.** Catches a thief using your browser out of sight.
- **Apps a stealer rewrites.** A program changing Discord, Exodus or Atomic Wallet is frozen.
- **Second strike.** Catches stealers that report to a Discord bot or webhook.
- **Untrusted folders.** What runs from a folder you mark is cut off the internet.
- **Camera on? You'll know.** The mic, remote access and network changes too.
- **Fake password window** (macOS). A fake system password window is frozen with its program.
- **Defender switched off?** (Windows) An exclusion or protection switched off is put back.
- **Admin prompt traps** (Windows). A program sneaking past the admin prompt is caught when it tries.

<img src="docs/baits.webp" alt="ABA's Baits screen: fake logins, wallets and keys where stealers look" width="800">

## In the terminal

`aba` opens a live dashboard. Some of the commands:

| Command | What it does |
|---|---|
| `aba alerts` | What touched your baits |
| `aba test` | Watch it catch a harmless fake stealer |
| `aba doctor` | Check that everything is armed (`--fix` repairs) |
| `aba trust <id>` | It's yours: undo everything, stop alerting about it |
| `aba kill <id>` | It's malware: end what an alert froze |
| `aba resume <id>` | Let it run again, without trusting it |
| `aba release` | Undo everything: reconnect, unfreeze, unblock |
| `aba bait list` | Planted baits and their health |
| `aba preset strict` | How ABA responds when something takes a bait |
| `aba update` | Install the latest signed version |
| `aba uninstall` | Remove ABA and every bait, and undo everything it changed |

`aba --help` lists them all. [`aba-cli`](aba-cli) is a small client for scripts and the terminal dashboard on a computer where ABA is installed.

## Install

- **Windows 10 and 11**, x64 and Arm: [ABA-Setup.exe](https://abetterantivirus.com/download/). If Windows asks: More info → Run anyway.
- **macOS 14 or newer**, Apple silicon and Intel: [ABA-macOS.pkg](https://abetterantivirus.com/download/). If macOS asks: System Settings → Privacy & Security → Open Anyway.
- **Linux** with systemd (Ubuntu 22.04+, Debian 12+, Fedora 39+ and others with WebKitGTK 4.1): a .deb, an .rpm, or one command:

  ```sh
  curl -fsSL https://update.abetterantivirus.com/install.sh | sh
  ```

ABA checks for a new version about once a day and installs it only if it's signed with ABA's release key. Turn on betas in Settings › Updates. Every release comes with a signed SHA-256 checksum list.

To remove ABA: on Windows, from Installed apps; on macOS and Linux, `sudo aba uninstall`.

## Build it yourself

With the Go version in [go.mod](go.mod):

```sh
go build -o aba ./cmd/aba
```

Tests and how the code is laid out: [CONTRIBUTING.md](CONTRIBUTING.md).

## Help

- Bugs and questions: [Discord](https://discord.gg/9SBt5BvGjh) or [hello@abetterantivirus.com](mailto:hello@abetterantivirus.com).
- Security problems: [security@abetterantivirus.com](mailto:security@abetterantivirus.com), see [SECURITY.md](SECURITY.md).
- Like ABA? [Support it on Ko-fi](https://ko-fi.com/vulnix).

## License

[GPL-3.0](LICENSE). Installers: [ABA app licence](LICENSE-APP.md).
