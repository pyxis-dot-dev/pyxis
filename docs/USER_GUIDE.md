# Pyxis User Guide

How to use the Pyxis app on Linux, Windows, and Android, the Android TV app, and the `pyxis` command-line
tool. "A computer" means Linux or Windows here.

**In a hurry?** [Create a vault](#create-a-vault), click **+** to add files, press `Ctrl+K` to find anything,
and lock the vault with the 🔒 button when you're done. The rest of this guide can wait until you need it.

Features marked **(0.4.0)** aren't in Pyxis 0.3.0 and older. **Settings & Security → About Pyxis** shows
which version you have.

## Contents

- [1. Create and open a vault](#1-create-and-open-a-vault): which kind to choose, the list of vaults
- [2. Lock and unlock](#2-lock-and-unlock): auto-lock, fingerprint or face unlock
- [3. What opens inside the vault](#3-what-opens-inside-the-vault): formats and limits
- [4. Viewers, players, and the editor](#4-viewers-players-and-the-editor): photos, videos, DVDs, music, PDFs, notes, archives
- [5. Add, find, organize, and export files](#5-add-find-organize-and-export-files): import, search, tags, themes
- [6. Keyboard shortcuts and gestures](#6-keyboard-shortcuts-and-gestures)
- [7. Look after a vault](#7-look-after-a-vault): space, duplicates, checking, repair
- [8. Passwords, keyfiles, and recovery keys](#8-passwords-keyfiles-and-recovery-keys)
- [9. Sync a vault and use it on several devices](#9-sync-a-vault-and-use-it-on-several-devices): synced folders, merging
- [10. Pyxis on an Android phone](#10-pyxis-on-an-android-phone): sharing, saving, vaults on a server
- [11. Pyxis on an Android TV](#11-pyxis-on-an-android-tv): photos, videos, and music with the remote
- [12. pyxisOS](#12-pyxisos)
- [13. The command line](#13-the-command-line)
- [14. Troubleshooting and questions](#14-troubleshooting-and-questions)

More detail elsewhere: [what Pyxis protects and what it doesn't](THREAT_MODEL.md),
[the file format](FORMAT.md), [Android in depth](ANDROID.md).

---

## 1. Create and open a vault

A vault is an ordinary folder that Pyxis fills with encrypted files. You can copy it, move it, and back it up
like any other folder. Never rename, change, or delete single files inside it.

### Create a vault

1. Choose **New vault…** on the start screen. Once you have a list of vaults, it's under **Add vault…**.
   - **On a computer,** pick an empty folder.
   - **On Android,** type a name and choose where to keep the vault: in `Documents/Pyxis`, in a folder of
     your choice, or inside Pyxis. A vault inside Pyxis is deleted when you uninstall the app.
2. Type a password twice. It needs at least **8 characters**, and a passphrase of several random words is much
   better.
3. Click **Create vault**.

The other settings are fine for almost everyone. This is what they do:

| Setting | What it does | Can you change it later? |
| :--- | :--- | :--- |
| **Encryption cipher** | **XChaCha20-Poly1305** (default) is fast on every device. **AES-256-GCM** is a little faster on processors with AES support. Both are strong. | No |
| **Unlock strength (Argon2id)** | How much work each password guess costs an attacker, and how long unlocking takes you. **Low** (19 MiB of memory) is for slow devices only, with a long passphrase. **Balanced** (64 MiB) is the default. **High** (256 MiB) costs four times as much per guess. **Paranoid** (1 GiB) needs 1 GiB of free memory on every device that opens the vault, so Android doesn't offer it. | Yes, together with the password |
| **For many small files** (0.4.0) | Every file and every preview takes up at least 256 KiB instead of 1 MiB. Good for notes, icons, and small photos. The vault can grow to 256 GiB instead of 1 TiB. | No |
| **For a synced folder** | See the next section. | By copying the vault into a new one |
| **Optional Keyfile 2FA** | Unlocking also needs a file that only you have. See [Keyfile second factor](#keyfile-second-factor-2fa). | Yes |

> [!IMPORTANT]
> Nobody can reset a forgotten password, including us. Keep a backup of your vault folder, and think about
> a [recovery key](#recovery-key).

### Which kind of vault do you need?

| | Ordinary vault (default) | Vault for a synced folder (experimental) |
| :--- | :--- | :--- |
| **Good for** | One computer, a USB stick, an external drive, backups, pyxisOS | Syncthing, Dropbox, Nextcloud and the like, several devices, a vault on your own server |
| **In its folder** | `vault.pxh` and one large file, `vault.pxc` | `vault.pxh` and many files in `packs` and `roots` |
| **A small change uploads** | Much or all of `vault.pxc` | About 1 MiB |
| **Two devices save at the same time** | Your sync app leaves a conflict copy, which you [merge](#merging-a-conflict-copy-or-another-vault) | Pyxis merges the changes by itself |
| **Without the password, one can see** | How much space the vault reserves | When you saved, and about how much |
| **It can hold** | 1 TiB (256 GiB with **For many small files**) | 1 TiB, or 4 TiB with **For more than 1 TiB** |
| **Opens in** | Every Pyxis app and pyxisOS; on a TV, only from a USB drive | Pyxis 0.3.0 and later, not pyxisOS |

Not sure? Take the ordinary one. You can [copy a vault](#copy-a-vault-into-a-new-one) into one of the other
kind at any time.

### Open a vault

- **On a computer,** choose **Open vault…** (or **Add vault… → Existing vault…**) and pick the file
  `vault.pxh` in the vault's folder. The other files of the vault must be in the same folder.
- **On Android,** choose the vault's folder. For one on a server, see
  [below](#opening-a-vault-on-a-server-from-an-android-phone).

### The list of vaults

*(0.4.0)* The start screen lists the vaults you opened or added. Tap one to open it. **Add vault…** makes a new
one, or puts an existing one on the list without opening it. On a computer, you can also drop vault folders on
the window.

The menu of a vault (⋮, the right mouse button, or a long press) has:

- **Pin to the top**, and **Rename…**, which only changes the name on the list, not the folder's.
- **Find it…**, if a vault is no longer where it was. If it is on a drive, connect that first.
- **Move…** to another folder, and **Copy path** (cleared from the clipboard after 30 seconds).
- **Remove from the list…**: the vault itself stays where it is.
- **Delete vault…**: deletes the vault for good, from this device and, if a sync app keeps its folder, from
  your others. You have to type the name of its folder. Pyxis has no copy.

**A password for the list.** In **Settings & Security → Auto-lock & Privacy** you can set one. Then the start
screen shows neither which vaults you have nor where they are until you type it, and what you open without it
is not remembered. The list is locked at every start and after inactivity, on Android also whenever you leave
the app, and if you like together with a vault. The lock at the top of the start screen locks it at once. On
Android, a fingerprint can open it. If you forget the password, reset the list with **Forgot it?** and add
your vaults again: they and their passwords stay as they are. The password does not hide the vaults' folders
themselves ([details](THREAT_MODEL.md#a-password-for-the-list-of-vaults-off-by-default)).

To keep no list at all, turn off **Remember the vaults you open** there.

---

## 2. Lock and unlock

Click 🔒 or press `Ctrl+K` and choose **Lock vault**. Locking closes every open file, stops the music, wipes
the keys and decrypted data from memory, and clears what Pyxis copied to the clipboard.

**Pyxis also locks by itself.** You can change this in **Settings & Security → Auto-lock & Privacy**:

- **Auto-lock after inactivity:** off, 1, 5, 15, or 30 minutes. The default is 15. A notice appears 30 seconds
  before, with a button to stay unlocked. An import, export, or similar job is finished first.
- **Lock when window is minimized / hidden:** off by default. On Android, Pyxis always locks when you leave
  the app, and when an SD card or USB drive is taken out.
- **Keep unlocked during video / slideshow playback:** off by default.

**An unsaved note isn't lost** (0.4.0). If the vault locks while you're writing, your text is in a new file next
to the note, called `name (unsaved changes).md`.

### Unlock with your fingerprint or face (Android)

Needs Android 9 or later and a fingerprint or face that Android rates as strong.

1. Unlock the vault with its password.
2. Open **Settings & Security → Quick unlock with biometrics**, type the password once more, and choose how often
   Pyxis should still ask for it:

   | | Strict | Balanced (recommended) | Relaxed |
   | :--- | :--- | :--- | :--- |
   | After this many quick unlocks | 5 | 10 | 25 |
   | This long after you last typed it | 1 hour | 24 hours | 7 days |
   | When the vault wasn't used for | 15 minutes | 1 hour | 4 hours |

3. Tap **Turn on quick unlock** and confirm with your fingerprint or face.

Pyxis always asks for the password after a restart of the phone, after three failed attempts, and when a
fingerprint was added. **Strict** also asks when Pyxis was closed. Changing the vault's password or master key
turns quick unlock off. **Lock & require password** in the same place locks the vault and asks for the password
next time. Quick unlock is a trade: it is easier, and weaker than typing the password
([how it works](BIOMETRIC.md)).

---

## 3. What opens inside the vault

You can store and export files of any type. These open right in the vault, without a decrypted copy on your
disk:

| Type | File names ending in | Good to know |
| :--- | :--- | :--- |
| **Photos** | `.jpg` `.jpeg` `.jfif` `.png` `.webp` `.gif` `.bmp` `.heic` `.heif` `.avif` | Up to 100 MiB each. A photo more than 20,000 pixels wide or high gets no preview. On Android, HEIC and AVIF pictures can have up to 134 megapixels. HEIC needs Android 9 or later, and [FFmpeg on a computer](#why-is-my-heic-or-svg-picture-not-shown). AVIF needs Android 12 or later, and is not shown on a computer. SVG is never shown. |
| **Videos** | `.mp4` `.m4v` `.mkv` `.webm` `.mov` `.avi` `.wmv` `.asf` `.mpg` `.mpeg` `.m2v` `.vob` `.vro` `.mts` `.m2ts` `.ogv` | WMV and ASF since 0.4.0. Files with copy protection (DRM) don't play. `.ts` files open as text, because that is also what TypeScript files are called. |
| **Music** | `.mp3` `.flac` `.ogg` `.opus` `.wav` `.m4a` `.aac` `.wma` | |
| **PDFs** | `.pdf` | Up to 512 MiB and 5,000 pages, with or without a password. Pyxis needs free memory of twice the file's size plus 128 MiB. (Up to 0.3.0: 64 MiB on phones.) Very large pictures in a PDF are left out: over 144 megapixels, on Android 72. |
| **Notes and text** | `.txt` `.md` `.csv` `.tsv` `.json` `.yaml` `.toml` `.xml` `.html` `.ini` `.log`, and most source code | Up to 16 MiB, in UTF-8. HTML is shown as text. |
| **Archives** | `.zip` `.7z` `.rar` | Up to 10,000 entries. Extracting: 64 GiB per file and 128 GiB in all on a computer, 16 and 32 GiB on Android. A new archive can have 2 GiB on a computer and 512 MiB on Android. |
| **Disc images** | `.iso` | Data discs and DVDs. No copy-protected discs, Blu-rays, or other discs that only use UDF. |

Android TV opens only photos, videos, and music.

---

## 4. Viewers, players, and the editor

Click a file to open it. The [shortcuts](#6-keyboard-shortcuts-and-gestures) for each viewer are in section 6.

### Photos and slideshows

- Zoom with the mouse wheel and `Ctrl`, by pinching, or with a double tap. **Rotate** turns the picture on the
  screen only; the file stays as it is.
- **Slideshow** goes through the pictures by itself, every 2 to 30 seconds, also in random order.
- **Remove the metadata from a photo:** open **Details** (`I`) and choose **Strip EXIF metadata**, or
  right-click the file. For JPEG, PNG, and WebP. Pyxis keeps the picture and its color profile and removes
  everything else: the GPS position, camera and software names, comments, embedded previews, and what some
  phones put after the picture (the video of a motion photo, the brightness data for HDR screens, so such a
  photo then looks as it does on a normal screen). The photo is changed in place and keeps its tags. The vault
  still remembers the day it was taken, encrypted like the names; the photo itself no longer says it. If
  Pyxis doesn't understand a file, it says so and leaves it as it is.

### Videos

Videos play straight from the vault. All videos in the folder form a **playlist** (`Q`), with shuffle and repeat.

- **Settings** in the player has the playback speed (0.25× to 3×), how the picture fits, the aspect ratio, zoom
  and rotation, the audio track, subtitles, an A-B loop, and **Autoplay next video**.
- **Subtitles** must be inside the video file. Separate `.srt` files are not loaded.
- **Choose the preview picture:** pause at a good moment and choose **Save current frame as thumbnail**. On
  Android, and on a computer without `ffmpeg`, this is how a video gets a preview at all.
- Pyxis remembers where you stopped in each video until you lock the vault.

### Playing a DVD image

Open the `.iso` from the vault. Nothing is extracted; the video is decrypted in memory as it plays.

- **Play** starts the longest title, which is normally the film. **Titles** lists every title on the disc with
  its length, for episodes and extras.
- You can also open any single video file on the disc, such as a `.vob` in `VIDEO_TS`. A film is split over
  several of these, so playing the title is what gives you the whole film with the right length.
- There are no DVD menus. Audio and subtitle tracks are picked in the player.
- **Copy-protected (CSS) discs do not play.** Pyxis says so and does not remove the protection.
- To watch DVD files you copied as loose `.vob` files, add them to the vault and open them like any other video.

On any other disc image, you can look through the folders, open pictures, text, PDFs, and videos, and extract
single files or everything into the vault. Music, archives, and disc images on it have to be extracted first.

### Music

Click a song and it plays in a small player at the bottom, while you go on browsing or writing. Click that
player for the **queue** (the songs of the folder), shuffle, repeat, and speed (0.75× to 2×). Music pauses when
you open a video and stops when the vault locks.

### PDF reader

- Search the text, click the page number to go to a page, zoom, rotate, and switch on **Dark reading invert**.
- For a PDF with a password, Pyxis asks for it each time and doesn't store it.
- Scripts, forms, and links in a PDF do nothing.

### Notes and text files

Make a new note with **+ → New text note…** or `Ctrl+N`, or click any text file.

- Markdown files can be shown as **Edit**, **Split**, or **Preview**. The preview loads no pictures from the
  internet and opens no links.
- Find & replace, undo and redo, a prose or monospace font, word wrap, and the font size are in the bar at the
  top.
- **Save** with `Ctrl+S`. Pyxis asks before it closes a note with unsaved changes.
- **Copy (auto-clears in 30s)** empties the clipboard again after 30 seconds.

### Archives

- **Pack files into an archive:** select them and choose **Compress**. The formats are `.7z` (default), `.zip`,
  and `.rar`, each with an optional password. `.7z` and `.rar` can also encrypt the file names. If you like,
  Pyxis deletes the originals in the vault once the archive is saved.
- **Look inside or extract:** click an archive, or select it and choose **Extract**. For files that already
  exist, choose **Keep both**, **Skip**, or **Replace**.
- Links in an archive, and entries that point outside the folder you extract to, are skipped, and Pyxis tells you
  how many. It refuses archives that would unpack to an absurd size.

---

## 5. Add, find, organize, and export files

### Add files

Click **+** at the top and choose **Add files…** or **Add folder…**. On a computer, you can also drag files and
folders onto the window. On Android, you can [share files to Pyxis](#share-files-to-pyxis). Links to other files
(symbolic links) are skipped.

- If the vault runs out of reserved space, Pyxis asks before it [grows](#space) (you can switch that to
  automatic).
- Adding the same file again adds it a second time. **Scan for duplicates** [finds such copies](#find-duplicates).

**Delete the originals after import** (off by default) is in **Settings & Security → Imports & Container
Growth**. Pyxis asks before each import and deletes an original only after it has read the encrypted copy back
and compared it. On a computer, it overwrites the original first. That is a best effort: SSDs, snapshots,
backups, and synced folders may keep a copy ([details](THREAT_MODEL.md#deleting-originals-after-import-best-effort-wipe)).
On Android, it is a plain delete.

### Find things

- **`Ctrl+K` finds everything:** files, folders, `#tags`, and actions, and also the text inside your notes. A
  hit in a note opens it at that line. On a phone, tap the search button in the toolbar.
- **The search field** above the files looks for names. Switch it between **All vault** and **This folder**.
- **Sort** by name, date, size, or type, and switch between a **grid** and a **list**. `Ctrl` and the mouse wheel,
  or a pinch, change the grid from 1 to 5 columns.
- **The timeline** (the calendar next to grid and list) shows the photos and videos of the open folder and all
  folders in it, month by month.
- **Which date is it?** For a photo or video, the day it was taken, if the file says so. Otherwise the day it was
  last changed, or, if Pyxis doesn't know that, saved in the vault. For what you added before Pyxis 0.5, open
  **Vault info & maintenance** (the ⓘ in the toolbar) and choose **Find dates**.

### Rename, move, copy, and delete

Select files with `Ctrl`+click, `Shift`+click, by dragging a box around them, or with a long press. Then use the
bar that appears, or the right mouse button.

- If a name is taken, choose **Replace**, **Keep both**, or **Skip**.
- **Undo** (`Ctrl+Z`) takes back the last move, rename, or move to the trash.
- **Delete** moves files and folders to the **Trash**, at the bottom of the sidebar. There you can restore them, or
  delete them for good. A restored file whose name is in use now gets a number.
- **Files stay in the trash for at least 30 days.** After that they are deleted for good the next time you add or
  delete something. Until then they need space in the vault, and **anyone with the password can still open them**.
- **To delete at once**, press `Shift+Delete`, or empty the trash. To do without the trash, turn off **Move deleted
  files to the trash** in **Settings & Security → Imports & Container Growth**.
- A file you **replace** when you move, copy, or extract something does not go to the trash.
- If one device deleted a file and another one changed it at the same time, the file comes back out of the trash.

### Tags

- Select files and choose **Tag** to add or remove tags.
- The **Tags** tab in the sidebar shows all files with a tag. The **⋯** menu of a tag renames or deletes it in the
  whole vault.
- A tag can have 48 characters, a file 32 tags, and a vault 10,000. Upper and lower case don't matter: `Beach`
  and `beach` are the same tag.

### Exporting

This is the only time Pyxis writes a decrypted copy to your disk.

- **On a computer:** select files or folders, choose **Export**, and pick a folder. Sub-folders are kept, and
  nothing is overwritten: a taken name gets ` (2)`. The export button inside a viewer saves that one file under a
  name you choose.
- The exported file keeps the date it was last changed.
- **On Android:** choose **Save to device**. Android gives the file a new date.
- pyxisOS and the TV app have no export.

### Appearance

**Settings & Security → Appearance → Customize theme & appearance…** has **Dark**, **Light**, and **System** modes, four dark
palettes (Midnight Slate, AMOLED Pure Black, Nord Arctic, Graphite), two light ones (Daylight, Warm Paper), seven
accent colors or your own (`#RRGGBB`), and settings for density, text size, and reduced motion.

---

## 6. Keyboard shortcuts and gestures

### File browser

| Input | Action |
| :--- | :--- |
| Click / tap | Open |
| Right-click | Menu for the file, the selection, or the folder |
| `Ctrl+K` | Find files, folders, tags, actions, and text in notes |
| `Ctrl+N` | New text note |
| `Ctrl+Shift+N` | New folder |
| `Ctrl+A` | Select everything shown |
| `Ctrl+click` / `Shift+click` | Add to the selection / select a range |
| Drag on the grid | Select with a box (hold `Shift` or `Ctrl` to add) |
| Long press (touch) | Start selecting |
| `F2` | Rename |
| `Delete` | Move to the trash |
| `Shift+Delete` | Delete for good |
| `Ctrl+Z` | Undo the last move, rename, or move to the trash |
| `Backspace` | Up one folder |
| `Esc` | Clear the selection or the search |
| `Ctrl+scroll` or pinch | More or fewer columns |

### Photos

| Input | Action |
| :--- | :--- |
| `←` / `→` or swipe | Previous / next photo |
| `Space` | Start or pause the slideshow |
| `+` / `-` or `Ctrl+scroll` | Zoom |
| `0` | Reset zoom and rotation |
| `R` | Rotate |
| `I` | Details |
| `Esc` or swipe down | Close |

### Videos

Press `?` or `H` in the player to see this list.

| Input | Action |
| :--- | :--- |
| `Space` / `K` or click | Play or pause |
| `←` / `→` | Back / forward 5 seconds |
| `J` / `L`, or double-tap left / right | Back / forward 10 seconds |
| `,` / `.` | Previous / next frame |
| `Home` / `End` | Start / end |
| `1`–`9` | Jump to 10–90 % |
| `↑` / `↓` or scroll | Volume |
| `M` | Mute |
| `[` / `]` | Slower / faster |
| `Backspace` | Normal speed |
| Hold on the picture | Double speed while you hold |
| `+` / `-`, `Ctrl+scroll`, or pinch | Zoom |
| `Z` | Reset zoom |
| `N` / `P` | Next / previous video |
| `Q` | Playlist |
| `S` | Shuffle |
| `R` | Repeat off, all, or one |
| `A` | A-B loop: set the start, set the end, clear |
| `C` | Subtitles |
| `F` or double-click | Fullscreen |
| `Esc` | Close the panel, leave fullscreen, or close the player |

### PDFs

| Input | Action |
| :--- | :--- |
| `←` / `→` or `PageUp` / `PageDown` | Previous / next page |
| `Home` / `End` | First / last page |
| `Ctrl+F` | Search |
| `+` / `-` | Zoom |
| `0` | Reset zoom |
| `Esc` | Close the search, or the reader |

### Text editor

| Input | Action |
| :--- | :--- |
| `Ctrl+S` | Save |
| `Ctrl+F` / `Ctrl+H` | Find / find and replace |
| `Esc` | Close the find bar, or the editor |

---

## 7. Look after a vault

Click **ⓘ** at the top for **Vault Info & Maintenance**. The same tools exist on the
[command line](#13-the-command-line), except the search for duplicates.

### Space

An ordinary vault reserves its space in advance, 64 MiB at first, so that its size doesn't tell how much is in it.

- **It grows** in steps of about 25 % when you add more than fits. Pyxis asks first, unless you choose **Grow
  automatically** in **Settings & Security → Imports & Container Growth**. **Grow to …** does it in advance.
- **Compact** gives back the space of files you deleted.

A [vault for a synced folder](#vaults-for-a-synced-folder) reserves nothing. It deletes old data by itself after
30 days, or at once with **Clean up now…**.

### Find duplicates

**Scan for duplicates** compares the contents of all files, whatever their names are. It shows identical files
together and marks the one it would **Keep**. Delete the others one by one or all at once, then **Compact** the
vault to get the space back.

### Check for damage

**Run integrity check** reads the whole vault and tells you whether anything in it is damaged or was changed.
It changes nothing. If a vault doesn't open at all, use **Check or recover damaged vault…** on its unlock
screen.

### Repair damage by itself

Disks sometimes damage or lose small parts of a file, and old USB sticks and SD cards do so more often. If you turn
on **Repair data** in **Vault Info & Maintenance**, Pyxis keeps a second file next to the vault, `vault.pxr`, with
which it can work out damaged parts again. It takes about 7% of the vault's size.

- **After a change,** Pyxis brings the file up to date while you leave the vault alone for a few seconds. If you
  close the app before that, it does so the next time you unlock the vault.
- **When something is damaged,** you can still open your files. Pyxis repairs the vault on the disk and tells you. The
  disk may be failing: make a backup.
- **Check and repair** reads the whole vault and repairs everything it can. Do that now and then, because damage can
  get too large to be repaired.
- **If `vault.pxh` is lost,** Pyxis restores it when you unlock the vault. (On pyxisOS, do that on a computer first.)
- **It can't help** if a large part of the vault is gone, or the whole disk. It is no backup.
- Vaults for a synced folder can't have repair data yet.
- Pyxis versions before this one ignore the file. If you change the password with one of them, open the vault
  with a new version once, or the old password still works with the copy of `vault.pxh` in `vault.pxr`.

### Recover a damaged vault

If a vault was damaged, for example because a stick was pulled out while saving, Pyxis may open it as
**Read-only**. Your files are safe to read.

1. Open **Check & recover…**, or **Vault Info & Maintenance**.
2. Under **Recover into a new vault**, enter a password for the new vault. Then choose **Choose destination &
   recover…** (on Android: **Recover into new vault**).

Pyxis copies everything that is intact into a new vault and doesn't touch the old one. **Include partially
authentic files** also keeps the undamaged beginning of a damaged file. The new vault opens with the password
alone: if the old one needed a keyfile, turn that on again.

### Copy a vault into a new one

**Copy into a new vault…** makes a new vault with the same password, keyfile, files, folders, and tags, but with a
new master key and without the recovery key. The old vault stays as it is. Check the new one, then delete the old
one yourself. Use it

- to turn an ordinary vault into one **for a synced folder**, or back (**With a single file…**),
- to give a vault for a synced folder a new master key (**With a new master key…**),
- to copy a vault from your phone [to a server](#opening-a-vault-on-a-server-from-an-android-phone).

- **If the new vault is on a network drive,** such as an `rclone` mount, wait until everything is uploaded before you
  delete the old one.
- Pyxis makes no copy while something in the vault is still missing or not merged, because you would delete it with
  the old vault.
- If Pyxis is stopped while it copies, the new folder has no `vault.pxh`: empty it and start again.

---

## 8. Passwords, keyfiles, and recovery keys

All of this is in **Settings & Security** while the vault is open. For a vault on a server, do it on a computer.

### Change the password, or replace the key?

Your files are encrypted with a random **master key**. The password only locks that key.

- **Change password** takes about a second, because it only changes the lock. Someone who has an *old copy* of
  the vault can still open that copy with the *old* password, and finds the same master key in it.
- **Replace vault master key (Rekey)** makes a new master key and encrypts everything again. It needs about as
  much free disk space as the vault has. Old copies can't open the vault any more. What was in them when they were
  copied stays readable with the old password.

| Your situation | What to do |
| :--- | :--- |
| You just want another password | **Change password** |
| Someone may know the old password *and* have an old copy of the vault | **Change password** with **Also replace master key (Rekey)** |
| The same, with a [vault for a synced folder](#vaults-for-a-synced-folder) | Change the password, then copy the vault with **With a new master key…** in **Vault Info & Maintenance**, and delete the old one |

### Keyfile second factor (2FA)

With a keyfile, unlocking needs **both** your password and one particular file. Any file will do, or let Pyxis make
one with **Generate keyfile…**. Keep it somewhere else than the vault, for example on a USB stick.

> [!WARNING]
> Keep a copy of the keyfile. If it is lost or changed by a single byte, only a recovery key opens the vault.

### Recovery key

A recovery key opens the vault if you forget the password or lose the keyfile. It is off until you choose
**Generate recovery key…**. Pyxis shows the key once (`PYXIS-XXXX-…`): print it or write it down.

- **To use it,** choose **Unlock with Recovery Key…** on the unlock screen and set a new password. The key is then
  used up, unless you choose to keep it.
- **Store it away from the vault,** in a safe for example. Whoever has both can read everything. Don't photograph it.
- **If someone else may have seen it,** replace the master key. That also removes the recovery key. Removing only
  the recovery key doesn't help against old copies of the vault.

---

## 9. Sync a vault and use it on several devices

### Can I sync my vault folder with Syncthing / Dropbox / Nextcloud?

Yes, a vault is an ordinary folder. If you do so regularly, use a
[vault for a synced folder](#vaults-for-a-synced-folder). For an ordinary one, follow these rules:

1. **Lock Pyxis before syncing.** Lock the vault on this device, let the sync app finish, and only then unlock it
   on another device. A vault that is saved while it uploads can arrive incomplete.
2. **Change the vault on one device at a time if you can.** If two devices saved changes, your sync app keeps one
   version and usually saves the other as a "conflict" copy. [Merge that copy](#merging-a-conflict-copy-or-another-vault).
   Until then its changes are missing in the vault.
3. **The sync service may keep old versions** of the vault, which an old password still opens
   ([details](THREAT_MODEL.md#tampering-deletion-and-rollback-honest-limits)).

### Vaults for a synced folder

> [!WARNING]
> New and experimental. Keep a backup. Pyxis 0.2.0 and older, and pyxisOS, can't open these vaults.

In an ordinary vault, everything is in one large file. Each change makes a sync app upload much or all of it
again. A vault for a synced folder is many files that never change once they are written, so a sync app uploads
only what is new: 1 MiB for an edited note or a new name, about 5 MiB for a photo of 3 MB with its preview.

**To make one,** tick **For a synced folder** when you create a vault. For a vault you have, choose
**Copy into a new vault…** in **Vault Info & Maintenance** ([more](#copy-a-vault-into-a-new-one)). If another device
saves in the old folder after that, choose **Merge another copy…** in the new vault and pick the old folder.

#### Everyday use

- **Two devices can save at the same time.** When you unlock the vault, Pyxis brings the changes together by itself.
  If both devices changed the same file, both versions stay, and Pyxis tells you their names, on the device that
  merged them. Delete the one you do not need.
- **While the vault is open**, Pyxis looks for changes of other devices when you come back to the window, and offers
  **Merge…**.
- **If not everything has arrived yet**, Pyxis opens the latest state it can read and tells you what is missing.
  Such a file is listed but does not open. Let the sync app finish, lock the vault, and unlock it again. If the
  sync app is done and something is still missing, look in its trash or version history for files in `packs`
  and `roots`.
- **Change the password on one device**, and let the sync finish before you change it on another one.

#### Rules for the folder

- **Never delete or rename files in `packs` and `roots`**, and let the sync app sync all of the folder. An app that
  keeps files "online only" must download them before Pyxis can read them.
- **To move the vault to another folder**, let the sync finish on all devices first. What arrives later stays in the
  old folder.
- **To go back to a backup**, restore it into a new folder. In the old folder, the newer files win.

#### Deleted files and space

- **Deleted data stays for 30 days**, after it has left the [trash](#rename-move-copy-and-delete). The time is for your other devices: one that has not got the newer changes yet
  can still read all files. A device can be away for longer. It then says that the vault is not completely synced
  until it has everything, and what you changed there is merged as always.
- **To delete it at once**, choose **Clean up now…** in **Vault Info & Maintenance**. Do this when **all your devices
  have synced everything**, and with the vault locked on the others. Then **keep this device connected until your sync
  app has finished**: until then, it may have the only complete copy. After that, deleted files cannot be recovered.
- **Parts of a save that never became complete** stay in the folder. If they are still there after a month,
  **Clean up now…** offers to delete them. Do that only if no device is still uploading: you can lose files with them,
  also some that you have not changed.

#### Privacy and size

- **Hide how full it is** (on by default) adds random data, so that the size of the folder says little about how much
  is in it. That takes up to a third more space, and at least 8 MiB (32 MiB in a very large vault). Now and then one
  save uploads more, when the vault reaches its next size. After you delete a lot, the folder shows about how much
  that was, until it grows again or you clean up. [What others can see anyway](THREAT_MODEL.md#vaults-for-a-synced-folder-packs-and-roots)
- **It can have up to 1 TiB**, with the padding and what was deleted in the last 30 days, and 100,000 files. For more,
  tick **For more than 1 TiB** when you make it. It can then have **4 TiB**, but:
  - Every save uploads at least 4 MiB instead of 1, and up to 16 MiB with tens of thousands of files. Each file takes
    up at least 256 KiB, and its preview as much again. So it is best for videos and other big files.
  - Pyxis needs up to 1 GB of memory while a nearly full one is open. That is too much for many phones.
  - Every device that opens all of it needs room for all of it. Several smaller vaults are often better.

### Merging a conflict copy or another vault

If your sync app left a conflict copy in the vault folder, Pyxis says so when you unlock the vault. Choose
**Merge…** there, or **Merge another copy…** in **Vault Info & Maintenance**. Pyxis first shows what would change, and
changes nothing until you choose **Merge**.

- New files, newer versions, new names, tags, and deletions are taken over from the other copy.
- If **both copies changed the same file**, both versions stay, next to each other. One of them gets a name like
  `photo (conflict 1a2b3c).jpg`. In the app you can choose to keep only one.
- If one copy deleted a file and the other one changed it, the changed file stays.
- Pyxis **never changes or deletes the other copy**. Check your files, then delete it yourself.
- If several devices have changes, merge on one of them, let the sync app finish, and only then change the vault on
  the others.

**Another vault's folder** can be merged too. If it has another password, Pyxis asks for it. Files from a vault that
has nothing to do with this one are only added, and nothing is deleted. On Android, the app offers only copies in or
next to the vault's folder that have the same key.

<details>
<summary>Special cases</summary>

- **A copy saved by Pyxis 0.2.0 or older** does not say which files were deleted. Files that only one copy has are then
  kept and listed; the app lets you delete them right there. So update Pyxis on all devices first.
- **A conflict copy from before a rekey** does not open with the vault's new key. Put it in a folder of its own, named
  `vault.pxc`, next to the old `vault.pxh`, and merge that folder with the old password.
- **A whole vault folder from before a rekey** merges like a conflict copy.
- **A vault for a synced folder where several devices saved at the same time:** Pyxis takes the state that would open
  there and says that it is not complete. Unlock that vault and merge there first.
- **"The other copy is damaged or not completely synced yet":** let the sync app finish and try again. Nothing was
  merged.

</details>

### "Another program replaced this vault's files"

Your sync app put a newer version of the vault in place while it was open here. Pyxis stops saving, because a save
would be lost or would damage the new version.

- **Keep my version as a copy** makes a new vault next to this one, called `<name> (my version)`, with everything that
  was saved here before the swap. It has the same password. On a computer you can pick another place. The change that
  was just refused may be missing from it: check, and make it again after unlocking the copy or the new version.
- **To bring the two together**, unlock the new version and merge the copy into it.
- **Lock vault** closes the version that was open. Unlock again to see the new one. If you did not keep a copy, the
  version you had open is gone from Pyxis, also when the vault locks by itself.
- If the sync app wrote into the existing file instead of replacing it, there is no version left to copy, and Pyxis
  says so. Look in the sync app's own version history.
- An import that deletes originals keeps every original it has not deleted yet.
- If the swap happens during a **rekey**, the rekey stops and the version that arrived is opened.

---

## 10. Pyxis on an Android phone

The phone app is the same app as on a computer, with a few differences. It has no internet permission, blocks
screenshots, and locks whenever you leave it.

### Share files to Pyxis

In your gallery or another app, choose **Share → Pyxis**. Unlock a vault, go to the folder you want, and tap **Import
here**. Up to 500 files at a time; they wait for 30 minutes. The originals stay where they are, unless you turned on
[deleting them](#add-files) and the other app allows it.

### Save files from the vault to the phone

Select them and choose **Save to device**. Pyxis warns you that the copies are not encrypted, then asks where to put
them. Other apps can read them from then on.

### Where your vaults are

- **`Documents/Pyxis`** (default) or any folder you choose, also on an SD card. Android asks you to give Pyxis access to
  all files, which it needs for this. The vault stays when you uninstall Pyxis, and you can copy it to a computer.
- **Inside Pyxis:** no other app can see it, and it is **deleted when you uninstall Pyxis**. **Move…** in the vault's
  menu takes it elsewhere.

### Opening a vault on a server from an Android phone

A [vault for a synced folder](#vaults-for-a-synced-folder) can stay on a server, such as a seedbox or a home server with
SFTP. Pyxis on Android opens it there, downloads only what you look at, and uploads only what you add or change. It
never goes online itself: another app connects to the server and shows its folders in Android's file picker.

(Pyxis 0.3.0 can only look at such a vault. Changing it needs 0.4.0.)

1. **On the phone, install an app that connects to your server** and works with Android's file picker. For SFTP, that is
   **SFTP-SAF** from F-Droid. Add your server in it.
2. **Get the vault onto the server.** You can copy a vault that is on the phone straight there, see below. Or make one on
   a computer with **For a synced folder**, and upload its folder or keep it in sync.
3. **In Pyxis, choose Open vault on a server…** (or **Add vault… → Vault on a server…**). Your server is in the menu
   **☰** of the file picker. Pick the vault's folder there, the one with `vault.pxh` in it. From then on it is on the
   start screen. A vault that you copied there with this phone is on it already.

**To copy a vault from the phone to the server**, open it and choose **Copy into a new vault…** in **Vault Info &
Maintenance**. Enter a name, set **Where to keep it** to **Choose folder, or a server…**, and tap **Copy**. Then pick a
folder on your server; the vault gets a folder of its own in it.

- The copy goes straight to the server, so it needs no space on the phone. Pyxis uploads all of the vault and downloads
  it once to check that it arrived, so **use Wi-Fi**. For a large vault, a computer is better.
- **Stay in Pyxis until it is done.** If you leave the app, the vault locks and the copy stops.
- If the copy is stopped or fails, Pyxis deletes what is on the server of it. If it can't, it says so, and you can delete
  that folder yourself. The vault on the phone is never changed.
- Open the new vault and look at your files before you delete the old one.

**Good to know about a vault on a server:**

- **You can add, change, and delete files** as in a vault on the phone, if the other app lets Pyxis write there. Each
  change is uploaded at once and downloaded again to check it. **Stay in Pyxis until it is done**: if you leave the app or
  the connection breaks, that change is not saved, and Pyxis says so. The files that were in the vault stay as they were.
- **If it says "View only"**, Pyxis may only read the folder. A vault that you opened with an older version has to be
  allowed once: lock it, choose **Open vault on a server…** and pick its folder again. If it still says so, the server or
  the other app allows no changes.
- **Some things need a computer:** a new password, recovery key, or keyfile, checking the vault, finding duplicates,
  copying it into a new vault, and [cleaning it up](#how-do-i-clean-up-a-vault-on-a-server). Deleted files use space on the
  server until then.
- **What other devices save** shows when you unlock the vault, or when you tap **Look for changes from other devices** at
  the top. If two devices saved at the same time, that also merges the changes. If you can only look at the vault, open it
  on a computer once to merge them.
- **What is downloaded stays on the phone, encrypted**, so that it need not be downloaded again: at most 1 GiB, and never
  more than a quarter of the free space. **Vault Info & Maintenance** shows how much it is and can delete it.
- **Without a connection, the vault does not open**, because Pyxis could not tell whether what it has is still the newest
  state. If the connection breaks while the vault is open, only what was downloaded can be seen.
- **Pictures without a preview** show an icon, and Pyxis makes no previews of videos: it would have to download all of
  them. Previews that were made on a computer are shown.
- The first time you unlock it, or open a file, can take a few seconds. A video starts before it is downloaded.
- **To take it off the list**, open its menu (⋮ or a long press) and choose **Remove from the list…**. That deletes what
  was downloaded, not the vault.

On Linux, `rclone mount` does the same for the desktop app and the command line.

---

## 11. Pyxis on an Android TV

<a id="pyxis-on-an-android-tv"></a>

The TV app is a separate download, `pyxis-<version>-androidtv.apk`. It shows the photos, videos, and music of a vault on
the TV, with the remote control, and never changes the vault. **It is new and experimental**: tell us what does not work
on your TV. Unlike all other Pyxis programs it uses the network, but it only connects to the server that you enter
([what that server can see](THREAT_MODEL.md#android-tv-a-vault-on-a-server)).

**From a USB drive:** plug in a drive with a vault on it and choose **Scan USB**. Both kinds of vaults work. The first time,
Android may ask you to let Pyxis see all files. If the vault needs a [keyfile](#keyfile-second-factor-2fa), have it on a USB
drive too and pick it on the unlock screen.

**From your own server,** over SFTP, WebDAV (HTTPS), or S3. This needs a
[vault for a synced folder](#vaults-for-a-synced-folder).

1. **Make a login that can only read the vault's folder**, just for the TV. With OpenSSH, for a user `pyxis-tv` and a
   vault in `/srv/pyxis-tv/vault`, that is this in `/etc/ssh/sshd_config` (the folder `/srv/pyxis-tv` must belong to
   `root`):

   ```text
   Match User pyxis-tv
       ChrootDirectory /srv/pyxis-tv
       ForceCommand internal-sftp -R
       AllowTcpForwarding no
   ```

2. **On the TV, choose Add Remote Vault** and enter the server, the login, and the folder with `vault.pxh` in it (`/vault`
   in the example). The Android TV app on a phone makes typing easier. With SFTP, the TV can also make an SSH key, so that
   you need no password. WebDAV and S3 need HTTPS with a certificate from a public authority, such as Let's Encrypt; a
   self-signed one is refused.
3. **Choose Test connection.** For SFTP, the TV shows the fingerprint of the server's key. Compare it with what
   `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` prints on the server, then trust it. If the key ever changes, Pyxis
   refuses to connect.
4. **Choose Save Vault.** The login is kept encrypted on the TV, or pick **Ask every time**. Pyxis refuses to keep it on a
   TV that has no hardware to protect it. The vault's password is never saved.

**Using it:**

- Browse by folder or tag, search for file names, and run slideshows. PDFs, notes, archives, and disc images can't be
  opened on the TV.
- In a video, press **left** or **right** to jump 10 seconds, or hold to go faster. **Up** or **down** opens the audio
  tracks, subtitles, speed, and playlist.
- To edit a saved server, test it, pin it, or remove it from the TV, hold **OK** on its card, or choose **Manage** first.
  Nothing on the server or a USB drive is changed or deleted.
- **Back** goes up one folder. At the top, press it twice to lock the vault. It also locks when you leave the app, when the
  TV goes to sleep, and when you pull out a USB drive.
- **It also locks after 15 minutes without a key press,** but not while a film, music, or a slideshow is playing. A notice
  comes 30 seconds before, and any key keeps the vault open. A slideshow that starts over never ends by itself: if the
  vault should lock then too, choose **Lock anyway** in **Settings**. (0.3.0 locks during a film. Press a key when the
  notice comes, or choose a longer time.)
- What was downloaded stays on the TV, encrypted: at most 1 GiB for each vault, and never more than a quarter of the free
  space. **Settings** shows how much it is and can delete it. There you can also choose a smaller limit, or **Off** to
  keep nothing. (0.3.0 forgets that choice when it is closed.) Removing the server from the TV deletes it too.
- If a vault needs more memory to unlock than the TV has, change its password on a computer with the **Balanced** strength.

---

## 12. pyxisOS

pyxisOS starts a PC from a USB stick and runs only Pyxis, from memory and without a network. Use it to open a vault on a PC
that you do not fully trust. The app is the one described here, without export, synced folders, and the list of vaults.
How to make the stick and use it is in the [pyxisOS User Guide](../pyxisOS/USER_GUIDE.md).

---

## 13. The command line

`pyxis` can do everything with a vault that doesn't need a screen. It isn't in the releases; build it with
`cargo install --path crates/pyxis-cli`.

- `pyxis <command> --help` explains every option.
- `<name>` is a name **inside the vault**, as `pyxis list` shows it, never a path on your disk.
- `--keyfile <file>` works with every command, for vaults with a [keyfile](#keyfile-second-factor-2fa).
- `--password-stdin` reads the passwords from standard input for scripts, one per line, in the order in which the command
  would ask for them. `create` and `passwd` read a new password only once.
- A command that fails returns a non-zero exit code.
- Every command that asks for the vault's password needs the vault to be locked in the app. Only `pyxis info` works at
  any time.

**Vaults**

| Command | What it does |
| :--- | :--- |
| `pyxis create <vault>` | Make a new vault. Options: `--algorithm xchacha20poly1305\|aes256gcm`, `--strength low\|balanced\|high\|paranoid`, `--pages <n>` (reserved pages, default 64), `--page-size <bytes>` (default 1 MiB; `--page-size 262144 --pages 256` is **For many small files**) |
| `pyxis create <vault> --synced` | Make a vault for a synced folder. `--no-padding`: smaller, but its size shows how full it is. `--large`: up to 4 TiB |
| `pyxis info <vault>` | Show the cipher, strength, capacity, and whether it has a keyfile or recovery key. No password needed. `--check-index` also unlocks the vault and checks its index |
| `pyxis convert <vault> <new-vault> --to synced\|single` | [Copy the vault](#copy-a-vault-into-a-new-one) into a new one, with a new master key. `--no-padding` and `--large` as above |

**Files**

| Command | What it does |
| :--- | :--- |
| `pyxis add <vault> <path>...` | Encrypt files or whole folders into the vault. `--into <folder>`: into a folder in the vault. `--auto-grow`: grow the vault if needed. `--wipe-originals`: wipe the originals after checking the copies (asks first, `--yes` doesn't) |
| `pyxis list <vault> [--tag <tag>]` | List ids, sizes, and names |
| `pyxis extract <vault> <id> <file>` | Decrypt one file, by its id |
| `pyxis export <vault> <name> <folder>` | Decrypt a file or a whole folder, by its name. Overwrites nothing |
| `pyxis mkdir <vault> <folder>` | Make an empty folder |
| `pyxis mv <vault> <from> <to>` | Rename or move |
| `pyxis cp <vault> <from> <to>` | Copy inside the vault |
| `pyxis rm <vault> <name>` | Delete a file, or a folder with `-r`. There is no undo, unless you add `--trash` |
| `pyxis trash list <vault>` | List what is in the trash |
| `pyxis trash restore <vault> <name>` | Put a file or folder back, by the name it had |
| `pyxis trash empty <vault>` | Delete everything in the trash for good |
| `pyxis tag add\|remove <vault> <tag> <name>...` | Add a tag to files, or take it off |
| `pyxis tag list <vault> [<name>]` | List all tags, or those of a file |
| `pyxis tag rename <vault> <from> <to>` | Rename a tag everywhere. Onto an existing tag, it merges the two |
| `pyxis tag delete <vault> <tag>` | Take a tag off every file |

If a name is taken, `add`, `mv`, and `cp` change nothing and list the conflicts. Choose something else with
`--on-conflict skip`, `replace`, or `keep-both`. `mv`, `cp`, and `mkdir` know `--auto-grow` too.

**Passwords and keys**

| Command | What it does |
| :--- | :--- |
| `pyxis passwd <vault> [--strength …]` | Change the password, and the strength if you like |
| `pyxis rekey <vault>` | Replace the master key and encrypt everything again. For a synced folder, use `convert … --to synced` |
| `pyxis keyfile generate <file>` | Make a random keyfile |
| `pyxis recovery create\|remove <vault>` | Make a new recovery key, or remove it |
| `pyxis recovery unlock <vault>` | Set a new password with the recovery key. The key is then used up, unless you add `--keep-recovery` |

**Maintenance and merging**

| Command | What it does |
| :--- | :--- |
| `pyxis grow <vault> --by 128MiB` | Reserve more space (or `--to <size>`, `--to-pages <n>`) |
| `pyxis compact <vault>` | Give unused space back. In a vault for a synced folder: delete everything that is not needed any more, now. It asks first (`--yes` doesn't). `--drop-unread`: also parts of saves that never became complete |
| `pyxis check <vault>` | Look for damage. Changes nothing |
| `pyxis protect <vault>` | Keep repair data next to the vault (`vault.pxr`). If there is some already: check the whole vault and repair damage. Commands that change the vault bring it up to date. `--off`: delete it |
| `pyxis recover <vault> <new-vault>` | Copy everything intact into a new vault. `--include-partial`: also the beginnings of damaged files |
| `pyxis merge <vault> <other>` | Take in the changes of a conflict copy (a `.pxc` file) or another vault's folder. `--dry-run` only shows them. `--other-keyfile <file>`: the other vault's keyfile. `--auto-grow` as above. Always keeps both versions of a file that both changed |
| `pyxis merge <vault>` | In a vault for a synced folder: bring together what several devices saved. Commands that change the vault do that by themselves, and commands that only read tell you when there is something to merge |

**Single files, without a vault**

| Command | What it does |
| :--- | :--- |
| `pyxis encrypt <file> <file.pxsf>` | Encrypt one file with a password (`--algorithm` as above) |
| `pyxis decrypt <file.pxsf> <file>` | Decrypt it |

---

## 14. Troubleshooting and questions

### The app doesn't start on Linux

The AppImage needs glibc 2.39 or newer: Ubuntu 24.04, Debian 13, or an up-to-date Arch, for example. Version 0.3.0 needs
2.43, so Ubuntu 26.04 or Arch. `ldd --version` shows what you have. If yours is too old, starting the AppImage in a
terminal shows a message such as ``version `GLIBC_2.43' not found``. Then use a newer version of Pyxis, or
[build it yourself](../README.md#for-developers).

### Windows says that `MSVCP140.dll` or `VCRUNTIME140.dll` is missing

This happens with version 0.3.0, on a PC without them. Later versions bring them along. Install Microsoft's
[Visual C++ Redistributable (x64)](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist), then start
Pyxis again.

### Windows SmartScreen warns about Pyxis

The Windows build is not signed, because certificates for that cost money. Check that you got the zip from the
[Releases page](https://github.com/pyxis-dot-dev/pyxis/releases), compare its checksum
([how](../README.md#download)), and choose **More info → Run anyway**.

### Video won't play on Linux

The AppImage has everything it needs. If you built Pyxis yourself, install `libmpv`:

- **Debian / Ubuntu:** `sudo apt-get install -y libmpv-dev mpv libgtk-3-dev liblzma-dev`
- **Arch Linux:** `sudo pacman -S --needed mpv gtk3 xz`

### Videos have no preview picture

On a computer, Pyxis makes them with `ffmpeg`, if it is installed. Without it, and on Android, open the video and choose **Save current frame as thumbnail**.

### "This vault is already open in another program"

A vault can be open in only one place at a time on a computer. Lock it in the app before you use it on the command line,
and wait for a running command to finish before you open the vault in the app.

### Not enough memory to unlock on Android

The vault was made with a high **Unlock strength**. Close other apps, or change the password on a computer and choose
**Balanced**.

### How do I clean up a vault on a server?

The phone can't do that, because it would have to download the whole vault. On a computer, mount the server's folder, for
example with `rclone mount --vfs-cache-mode writes`, open the vault there, and choose **Clean up now…** in **Vault Info &
Maintenance**, or run `pyxis compact <vault>`. Lock the vault on all other devices first.

### Why is my HEIC or SVG picture not shown?

SVG pictures can contain scripts, so Pyxis refuses to show them. HEIC pictures, as iPhones take them,
are decoded by Android itself (Android 9 or later). On a computer, Pyxis uses FFmpeg for that, as for the previews of videos.
Install it (Arch: `pacman -S ffmpeg`; Ubuntu: `apt install ffmpeg`; Windows: put `ffmpeg.exe` on `PATH`), and start Pyxis
again. The `ffmpeg-free` of Fedora can't decode HEVC, which HEIC is made of; the one from RPM Fusion can. pyxisOS doesn't show
HEIC pictures yet.

### What does Pyxis store outside the vault?

- A small settings file (`settings.json`): your preferences, and the list of vaults with their paths and names, unless you
  gave the list a password or turned it off. **Settings & Security → About Pyxis** shows where it is.
- On Android, the files for quick unlock, if you use it.
- On Android, what was downloaded of a vault on a server, encrypted. On a TV, also the servers you saved, with their
  logins encrypted.
- While Pyxis packs an archive, encrypted temporary files that it deletes afterwards.

No file names, contents, or passwords from a vault are in the settings
([details](THREAT_MODEL.md#metadata-the-app-stores)). Pyxis sends nothing to anyone.

### Pyxis feels slow

Open **Settings & Security → About Pyxis → Open Diagnostics log**. It shows whether the app got stuck and when, and helps
with a [bug report](https://github.com/pyxis-dot-dev/pyxis/issues). It is only in memory, and contains no file names,
contents, or passwords.
