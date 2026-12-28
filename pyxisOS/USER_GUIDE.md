# pyxisOS User Guide

This guide is for people who use pyxisOS to open their Pyxis vaults. You do not need to know anything about Linux, firmware or encryption to follow it.

For what pyxisOS is and why it exists, see [README.md](README.md). For the Pyxis app itself (viewers, keyboard shortcuts, tags, archives, password changes), see the main [Pyxis user guide](../docs/USER_GUIDE.md): the app on pyxisOS is the same app, with a few features removed for safety (listed in [What pyxisOS will not do](#9-what-pyxisos-will-not-do)).

## Contents

1. [Words used in this guide](#1-words-used-in-this-guide)
2. [What you need](#2-what-you-need)
3. [Making a pyxisOS stick](#3-making-a-pyxisos-stick)
4. [Starting pyxisOS](#4-starting-pyxisos)
5. [The start screen: allowing a stick and opening a vault](#5-the-start-screen-allowing-a-stick-and-opening-a-vault)
6. [Your phrase: knowing the stick is yours](#6-your-phrase-knowing-the-stick-is-yours)
7. [Working in a vault, locking and leaving](#7-working-in-a-vault-locking-and-leaving)
8. [Moving and rescuing vaults](#8-moving-and-rescuing-vaults)
9. [What pyxisOS will not do](#9-what-pyxisos-will-not-do)
10. [Messages you may see](#10-messages-you-may-see)
11. [Troubleshooting](#11-troubleshooting)

---

## 1. Words used in this guide

- **pyxisOS stick:** the USB stick you start the PC from. It holds pyxisOS, and can also hold a vault partition.
- **Vault stick:** a USB stick that holds your vault, a folder with the two files `vault.pxh` and `vault.pxc`. A vault made for a synced folder, with `packs` and `roots` folders instead of `vault.pxc`, can't be opened on pyxisOS yet. The vault stick can be the pyxisOS stick itself (in its extra partition) or a second stick.
- **Secure Boot:** a PC firmware feature that refuses to start software that is not signed by a key the PC trusts. It is how the PC proves pyxisOS was not changed.
- **TPM:** a security chip built into most PCs made since about 2016. pyxisOS uses it for your phrase.
- **Panic lock:** an emergency stop that closes everything and wipes the app's memory.

## 2. What you need

- **A PC** with a 64-bit Intel or AMD processor and UEFI firmware. Almost every PC made since about 2012 qualifies. Very old PCs that only have a "legacy BIOS" will not start pyxisOS. Macs with Apple chips (M1 and later) are not supported.
- **At least 4 GB of memory (RAM).** pyxisOS copies itself into memory when it starts, so the stick can be pulled out afterwards. On a PC with less, pyxisOS shows a "needs 4 GB" message and stops. Nothing on the PC is touched.
- **A USB stick** for pyxisOS. The system takes about 1.4 GB, so a 2 GB stick is enough. Use 8 GB or more if your vault will live on the same stick.
- **A keyboard.** A mouse or touchpad helps but is optional: every screen works with the keyboard.
- **Recommended:** Secure Boot switched on, and a TPM 2.0 chip. Without them pyxisOS still works, but it cannot prove to you that it was not changed (see [section 6](#6-your-phrase-knowing-the-stick-is-yours)).

pyxisOS never uses a network. You do not need Wi-Fi or a cable, and it would not use them if they were there.

## 3. Making a pyxisOS stick

You need a computer running Linux to use the stick tool, plus the pyxisOS image file (`image.raw`). Someone who builds pyxisOS gives you this file, or you build it yourself with [BUILDING.md](BUILDING.md).

> **Warning:** making the stick erases everything on it.

### With the stick tool (recommended)

1. Plug in the stick and find its device name, for example with `lsblk`. It looks like `/dev/sdb`. Make sure it is the stick and not one of your computer's own disks.
2. Run:

   ```sh
   sudo scripts/make-stick.sh --image /path/to/image.raw /dev/sdX
   ```

   Replace `/dev/sdX` with the stick's name. The tool asks you to type the name again before it erases anything.
3. The tool writes pyxisOS, reads it back to check every byte, and then uses the rest of the stick for an empty **vault partition** called `PYXISVAULT`.

Options you may want:

| Option | What it does |
| :--- | :--- |
| `--fs exfat` | Formats the vault partition as exFAT (the default). Files can be any size. |
| `--fs vfat` | Formats it as FAT32 instead. Single files are limited to 4 GB. |
| `--vault-size 8G` | Makes the vault partition 8 GB instead of all the free space. |
| `--yes` | Skips the confirmation question. Be careful with this. |

The vault partition is an ordinary partition that Windows, macOS and Linux can read, so you can copy your vault onto it from your usual computer. pyxisOS never creates, resizes or formats partitions itself.

### With another image writer

Any tool that writes a raw disk image to a stick works, for example `dd` on Linux or macOS. Without the stick tool you get no vault partition, so keep your vault on a second stick.

### Getting a vault onto a stick

The vault partition starts empty. You can:

- create a new vault there from pyxisOS ("New vault on this stick", [section 5](#creating-a-new-vault));
- copy an existing vault folder (the one holding `vault.pxh` and `vault.pxc`) onto it from your usual computer;
- import a vault from another stick inside pyxisOS ([section 8](#import-a-vault-to-another-stick)).

## 4. Starting pyxisOS

### Starting the PC from the stick

1. Plug the pyxisOS stick in while the PC is off.
2. Turn the PC on and open its **boot menu**. The key depends on the maker: often `F12`, `F11`, `F10`, `F9`, `F8` or `Esc`, shown briefly on screen at power-on.
3. Choose the USB stick. Pick the entry that says "UEFI" if there are two.

### First start on a PC: enrolling the pyxisOS key

The first time you start pyxisOS on a PC with Secure Boot on, the PC does not know the pyxisOS key yet. A blue screen called **MOK management** (Shim UEFI key management) appears instead of pyxisOS. You approve the pyxisOS key once, and that PC then trusts it from now on:

1. Press a key when the blue screen asks you to (you have about 10 seconds; if you miss it, restart).
2. Choose **Enroll key from disk**.
3. Choose the stick (it may be shown as a long name or as `EFI` / `NO VOLUME LABEL`), then the file **`ENROLL-pyxisOS-key.cer`**.
4. Choose **Continue**, then **Yes** to enroll the key.
5. Choose **Reboot**. Start from the stick again (step 2 above).

This only changes the PC's list of trusted keys for starting software. It does not change Windows or anything stored on the PC. If you do not want to change the PC at all, you can switch Secure Boot off instead, but then pyxisOS cannot prove it was not changed and warns you every time.

### What happens while it starts

pyxisOS checks the system it is about to start, then copies itself from the stick into memory. On a slow USB 2 stick this takes a minute or two. Once the start screen shows, pyxisOS no longer reads the pyxisOS stick, and you may pull it out. Pulling it out does **not** trigger panic lock (but see [section 7](#pulling-out-a-stick) for a vault stick).

The screen stays mostly quiet while pyxisOS starts. If the PC has less than 4 GB of memory, a framed message says so and the PC stops: hold the power button to turn it off.

## 5. The start screen: allowing a stick and opening a vault

### Yellow notice: "This PC did not verify pyxisOS"

If this notice appears at the top, nothing checked that the system on the stick is genuine. The usual reasons are that Secure Boot is switched off or in "setup mode" on this PC. Someone who had the stick could have changed it to record your password. **Only unlock if you are sure the stick has not been out of your control.** To make the notice go away, switch Secure Boot on in the PC's firmware settings and enroll the pyxisOS key ([section 4](#first-start-on-a-pc-enrolling-the-pyxisos-key)).

### Allowing a USB stick

pyxisOS blocks every USB storage device until you say otherwise, including the stick it started from. This stops a hostile device from being read without you asking.

1. Plug in the stick that holds your vault (or leave the pyxisOS stick in, if the vault is on it).
2. The start screen lists each stick by its name. Choose **Use \<stick name\>** for yours.
3. pyxisOS reads the stick, **read-only**, and lists the vault folders it finds.

"Phrase folder found, not checked yet" under a vault only means that a folder for phrases is there. It proves nothing about the stick: the phrase box on the unlock screen does ([section 6](#6-your-phrase-knowing-the-stick-is-yours)).

If your stick is not listed, choose **Look for sticks again**. pyxisOS reads FAT32, exFAT and ext4 sticks. Other formats (NTFS, for example) are not shown. A stick whose only content is pyxisOS itself (the pyxisOS stick without a vault partition) is not offered either.

A keyboard, mouse or USB hub works straight away. Other USB devices (network adapters, webcams, phones, devices that pretend to be a keyboard but also have other functions) are blocked.

### Opening a vault

Choose the vault in the list. The unlock screen shows:

1. the yellow notice, if this PC did not verify pyxisOS;
2. your **phrase** box ([section 6](#6-your-phrase-knowing-the-stick-is-yours));
3. the password field.

Check the phrase box before you type your password. Then unlock as usual. Keyfiles and recovery keys work as in the desktop app.

### Creating a new vault

On a FAT32 or exFAT stick with no vault yet, choose **New vault on this stick**, type a folder name, and follow the steps of the desktop app (password, strength, optional keyfile). ext4 sticks are read-only for now and show "(ext4: read-only for now)".

## 6. Your phrase: knowing the stick is yours

Someone could swap your pyxisOS stick for a copy that looks the same but records your password. The phrase is how you notice.

- **Saving it:** while a vault on a stick is unlocked, press `Ctrl+K` and choose **Phrase for this PC** (it is also in Settings). Type something you will recognize, such as a short sentence. It is not a password and does not need to be secret from you, only memorable. Choose **Save**.
- **What pyxisOS does with it:** it locks the phrase to this PC's TPM chip and to the genuine, signed pyxisOS, and stores the locked file next to your vault, in a folder called `pyxisos-phrase`. Only the genuine pyxisOS, started on this same PC, can unlock it again.
- **Every time after that:** before you type your password, the unlock screen shows **Your phrase** with your text.

The phrase is per PC. If you use several PCs, save it once on each. Saving it again on the same PC replaces the old one.

What the phrase box can say:

| Message | Meaning | What to do |
| :--- | :--- | :--- |
| **Your phrase** and your text | This is the genuine pyxisOS on a PC where you saved it. | Unlock. |
| **No phrase saved for this vault** | You have never saved a phrase for this vault. | Unlock, then save one. |
| **This PC cannot show your phrase** | The PC has no TPM chip. | pyxisOS cannot prove the stick is genuine here. Decide whether you trust the stick. |
| **Your phrase could not be shown** | No saved phrase opens on this PC. | Expected on a PC where you never saved one. **On a PC where you saw your phrase before, do not unlock**: the stick or the PC may have been tampered with. |

A firmware update on the PC, or a change to its Secure Boot settings, can also stop the phrase from showing. A new version of pyxisOS does not: the phrase is tied to the pyxisOS signing key, not to one version. If you know the PC's firmware or Secure Boot settings changed, and you trust the stick, unlock and save the phrase again.

## 7. Working in a vault, locking and leaving

Inside a vault, the app works as described in the [Pyxis user guide](../docs/USER_GUIDE.md). Files you open are decrypted in memory only. Files you add are encrypted straight into the vault.

While a vault is unlocked, only its own folder on the stick can be written to. The rest of the stick stays read-only.

### Locking

Lock the vault with the lock button, with `Ctrl+K` then **Lock vault**, or by letting auto-lock run (set its delay in Settings). Locking wipes the keys from memory and closes the vault folder for writing. The stick stays allowed and readable, so you can open the vault again.

### Panic lock: `Ctrl+Alt+Escape`

Press `Ctrl+Alt+Escape` at any time, on any screen, including inside dialogs. pyxisOS then, in this order:

1. locks the vault and wipes its keys;
2. kills the app outright, so the system clears every page of memory the app used;
3. unmounts every stick and blocks every USB stick again;
4. empties its RAM working area and drops the system's file caches;
5. switches radios off again;
6. restarts the app at the start screen.

You will have to allow your stick again. Nothing is lost: a vault that was in the middle of saving is protected by the vault format's crash safety.

### Ejecting a stick

On the start screen, choose **Eject** above the stick's vaults. pyxisOS closes the volume and blocks the stick again, and says when you can unplug it. To use it again, choose **Use \<stick name\>**.

A stick with several volumes has an **Eject** for each. pyxisOS blocks the stick only when the last one is ejected. **Look for sticks again** opens all volumes of a stick that is still allowed.

### Pulling out a stick

- **The pyxisOS stick:** pull it out whenever you like once the start screen has shown. pyxisOS runs from memory.
- **The vault stick, while the vault is locked:** safe to pull out.
- **The vault stick, while the vault is unlocked:** this triggers **panic lock** (on FAT32 and exFAT sticks, where the vault folder is open for writing). It is a deliberate emergency stop: grab the stick and everything closes. If the vault was saving at that moment, it opens next time as it was before that save, or as "stopped in the middle of saving" (see [section 8](#recover-a-vault-that-stopped-in-the-middle-of-saving)).

For an ordinary end of work, lock first, then pull the stick out.

### Turning the PC off

Lock the vault, then press the PC's power button briefly, or hold it to force the PC off. Either way nothing is left behind: all of pyxisOS lived in memory.

## 8. Moving and rescuing vaults

### Import a vault to another stick

This copies a vault from one stick to another, for example from an old stick to a new one, without ever decrypting files to the stick.

1. Allow both sticks. The target must be FAT32 or exFAT.
2. On the start screen, open **More actions** (⋮) next to the vault you want to copy and choose **Import to another stick**. It only appears when a second writable stick is allowed.
3. Choose the target stick and a folder name, and type the vault's password. pyxisOS checks the password first, without changing anything.
4. pyxisOS copies the encrypted vault files and opens the copy.

The copy keeps the same password. Only the two encrypted vault files are copied, not the saved phrases: save the phrase again for the new copy on each PC.

### Recover a vault that stopped in the middle of saving

If a stick was pulled out or the power failed while a vault was saving, the vault may open **read-only** with the banner *"This vault stopped in the middle of saving and is read-only. Your files are safe to read."* The banner has a **Recover this vault…** button. If the vault does not open at all, use **More actions** (⋮) next to it on the start screen, then **Recover damaged vault**. Check the phrase box there before you type your password. A vault that needs a keyfile can only be recovered from the banner.

Recovery copies every file that can still be read into a **new** vault. The damaged vault is never changed, so you can try again. You can recover:

- onto **the same stick**, into a new folder (the name is suggested; you can change it);
- onto **another stick** you have allowed, under **Recover onto** / **Target USB stick**.

Type the vault's password and choose **Recover vault**. When it is done, pyxisOS shows how many files were **Recovered** and **Partly recovered**, and offers **Open recovered vault**. The new vault keeps the same password. The phrase for this PC, any recovery key and any keyfile were **not** copied: set the phrase again (`Ctrl+K`, **Phrase for this PC**), and create a new recovery key or keyfile in Settings if you used one. Once you have checked the new vault, you can delete the old folder from your usual computer.

## 9. What pyxisOS will not do

These are deliberate. Each one closes a way for your data to leak.

- **No plaintext export.** There is no "Save to device" or "Export" of decrypted files. To get a file out, use the desktop Pyxis app on a computer you trust.
- **No network.** No Wi-Fi, no wired network, no Bluetooth. Video and audio play from memory only.
- **No access to the PC's own disks.** The PC's internal drives are never opened for writing, and pyxisOS does not show them.
- **No terminal, no file manager, no browser.** The app is the only thing on screen.
- **No writing outside the open vault.** A stick is read-only except for the one vault folder you have unlocked.
- **No formatting or partitioning.** Use `make-stick.sh`, or your usual computer, to prepare sticks.
- **No settings stored on the PC.** Settings that must persist live inside the vault (encrypted), or nowhere.

## 10. Messages you may see

| Message | Meaning |
| :--- | :--- |
| *pyxisOS cannot start on this PC: it needs 4 GB of memory.* | The PC has too little RAM. Nothing on it was read or changed. Use another PC. |
| *This PC did not verify pyxisOS* | Secure Boot is off or in setup mode. See [section 5](#yellow-notice-this-pc-did-not-verify-pyxisos). |
| *pyxisOS found nothing it can open on this stick. It reads FAT32, exFAT and ext4 volumes.* | The stick is formatted with something else (NTFS, for example), or is empty. |
| *No vault on this stick yet.* | The stick has no vault folder. Create one, or copy one onto it. |
| *Plug in the USB stick with your vault.* | No stick is allowed yet. |
| *This vault stopped in the middle of saving and is read-only.* | See [section 8](#recover-a-vault-that-stopped-in-the-middle-of-saving). |
| Phrase messages | See the table in [section 6](#6-your-phrase-knowing-the-stick-is-yours). |

## 11. Troubleshooting

**The PC starts Windows (or its usual system) instead of pyxisOS.**
Open the boot menu at power-on and choose the USB stick, the "UEFI" entry if there are two. Some PCs need "USB boot" enabled in the firmware settings first.

**The PC says "Security violation", "Verification failed" or shows a blue MOK screen.**
This is the first-start key enrollment. Follow [section 4](#first-start-on-a-pc-enrolling-the-pyxisos-key). If you missed the countdown, restart and try again.

**The PC refuses the stick entirely, or shows "no bootable device".**
The PC may be BIOS-only, or the stick was not written correctly. Remake it with `make-stick.sh`, which checks every byte.

**The screen stays black, or the PC turns off during start.**
pyxisOS stops on purpose if the system on the stick fails its check (a damaged or changed stick). Remake the stick from a known-good image. If it happens on every stick, the PC's graphics may not be supported: try another PC.

**My stick is not listed on the start screen.**
Choose **Look for sticks again**. Try another USB port. The stick must be a plain USB storage device: phones, card readers that also act as something else, and "keyboard + storage" combo devices are blocked.

**I can open my vault but cannot add files.**
The stick is ext4 (read-only for now), or the vault was opened read-only because it stopped in the middle of saving (see [section 8](#recover-a-vault-that-stopped-in-the-middle-of-saving)). Use a FAT32 or exFAT stick.

**A file over 4 GB will not fit.**
The stick is FAT32, which limits single files to 4 GB. The vault container grows in pieces, but use an exFAT stick for very large vaults.

**My phrase stopped showing on a PC where it used to.**
If you just updated the PC's firmware or changed its Secure Boot settings, that is expected: unlock and save the phrase again. Otherwise, do not unlock: the stick or the PC may have been tampered with.

**Keyboard keys do not work.**
Use a plain USB keyboard. Keyboards that also expose storage, network or audio functions are blocked by design. A built-in laptop keyboard usually works.
