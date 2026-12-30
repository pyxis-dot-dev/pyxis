# Security policy

If you find a way to read, change or destroy data in a Pyxis vault that the documentation says is
protected, please report it privately so it can be fixed before it is made public.

## Status

Pyxis has **not had an independent security audit**. Its building blocks are established RustCrypto
libraries, but the way Pyxis combines them is its own design and has not been reviewed externally.
Do not rely on it for data you cannot afford to lose or expose, and keep backups.

## Reporting a vulnerability

Use **GitHub private vulnerability reporting** on this repository ("Security" tab → "Report a
vulnerability"). Do not open a public issue for security problems.

Include the affected commit, the platform, steps to reproduce or a proof of concept, and what an
attacker gains. Never include real personal data or real vault passwords.

Reports are handled on a best-effort basis; expect a reply within two weeks.
There is no bug bounty.

## Supported versions

Only the latest tagged release and the default branch (`main`) are supported.
The current on-disk format is header version 3, with index version 3 in an ordinary vault (`vault.pxh` +
`vault.pxc`) and index version 4 in a vault for a synced folder (`vault.pxh`, `packs/`, and `roots/`); see
[docs/FORMAT.md](docs/FORMAT.md).

## In scope

- The vault format and its cryptography (`crates/pyxis-core`): confidentiality of contents and
  names, integrity of container pages, superblocks, and the header, key derivation and handling, and
  the parsing of untrusted files.
- The CLI (`crates/pyxis-cli`) and the desktop/Android app (`app/`, `crates/pyxis-service`,
  `crates/pyxis-ffi`), including:
  - the file manager: container updates, copy and re-encrypt, `check` / `recover` / `compact`, and
    export to a folder with hostile-name cleaning;
  - in-vault archive creation/extraction (`.zip`, `.7z`, `.rar`) and in-vault PDF viewing (`.pdf`):
    path traversal/symlink/bomb defenses, zero plaintext temp files, encrypted scratch spillover,
    and active-content isolation;
  - "Delete originals after import": deleting a file the user didn't choose, deleting an original
    whose vault copy wasn't verified, or following a symlink or hard link out of the chosen files;
  - the `pyxis://` in-memory `libmpv` stream bridge, the pure-Rust `.avi` RIFF pre-validator, and the
    desktop loopback thumbnail server;
  - the network code of the Android TV app (`crates/pyxis-service/src/remote/direct/`): a server that
    gets more than the limits in the threat model, a login sent to the wrong server, or network code in
    any other Pyxis program (Vault Law 19);
  - tags (in the container index): reading or forging tags without the key, tags appearing in file names or in
    plain text on disk, or crafted container pages crashing Pyxis or making it destroy data;
  - error messages that reveal a key, a password or decrypted content;
  - anything that could write plaintext to disk unexpectedly, leave decrypted screens/dialogs open
    after vault lock, or expose decrypted data to other programs or web pages.

## Not considered vulnerabilities (documented limitations)

These are known and described in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md):

- Metadata visible without the password: the reserved capacity of the container file (`vault.pxc`),
  the algorithm, and the Argon2 parameters (including which strength preset) in `vault.pxh`. A vault for
  a synced folder also shows how many saves there were, when, and about how large each was.
- Container rollback: replacing `vault.pxc` with an older copy — or restoring only the superblock
  pages (keeping as little as one previous superblock page for a one-commit rollback) — is not
  detected without external state. The same goes for deleting the newest files in `roots/`.
- A vault created with the "Low" Argon2 preset being cheaper to guess-test (it is documented and
  warned about).
- An old `vault.pxh` copy still opening with the old password after `passwd`, and still holding the
  unchanged master key. (Run `rekey` to replace the key; copies made before a rekey still open their
  own files with the old password, see the threat model.)
- "Delete originals after import" leaving recoverable copies on SSDs, journaling or copy-on-write
  file systems, snapshots, backups, cloud sync or trash folders, and its time-of-check/time-of-use
  limits against other programs running as you. It is documented as best effort.
- The app's list of vaults revealing where they are and what you call them, unless you give the list a
  password or turn it off.
- Auto-lock not running while the computer is asleep or the app is frozen (it locks on the next tick,
  and Flutter pops all pushed viewer/settings/dialog routes back to the lock screen).
- Weak passwords being guessable. Only a minimum length of 8 characters is enforced for new
  passwords.
- Anything requiring malware, admin/root access or physical access to an **unlocked** machine; keys
  or decrypted data reaching swap, hibernation files or crash dumps; decoded textures or buffers
  held in Flutter/GPU or `libmpv` memory until evicted.
- Other local programs reaching the desktop loopback port without the secret token (missing/wrong
  token gets `404`; any `Origin` header gets `403` with zero CORS headers; non-`GET`/`HEAD` methods
  get `405`).
- Platform and codec issues, such as `libmpv` decoder quirks or untested Windows desktop
  video paths.

A report showing that one of these is worse than documented (for example, plaintext appearing on
disk, or the token leaking) **is** in scope.
