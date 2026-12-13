# Pyxis & pyxisOS Moonshot Ideas

Exploratory, uncommitted ideas that build on owning the full stack: the authenticated container format (`pyxis-core`), the offline desktop & Android apps, and the air-gapped, `toram`, TPM-attested OS (`pyxisOS`).

These are separate from the committed phases in [ROADMAP.md](ROADMAP.md) (sharded cloud sync, Android direct-to-vault camera, post-quantum hybrid sharing) and the security fixes in [pyxisOS/REMEDIATION.md](pyxisOS/REMEDIATION.md). None of these relax [LAWS.md](LAWS.md) or [pyxisOS/laws.md](pyxisOS/laws.md).

---

## Top Idea (Flagship Dream)

### ★ Honey-Encrypted Vaults: *Every* Wrong Password Opens a Real Fake Vault
- **The dream:** Implement Honey Encryption (Juels–Ristenpart, Eurocrypt 2014) using a Distribution-Transforming Encoder (DTE) over an opt-in Pyxis honey-vault mode. Typing the real password unlocks the real vault; typing *any* wrong password never returns "wrong password"—instead it deterministically decodes a 100% syntactically valid, internally consistent, plausible fake vault (realistic folders, mundane notes, valid PDFs, believable photos).
- **Why it's extraordinary:** Defeats brute-force cracking *information-theoretically*, not just computationally—even an attacker with infinite compute literally cannot tell which decrypted vault is the real one. Also eliminates the "wrong password" oracle under coercion.
- **Practical stepping stone:** Start with a constrained domain where a realistic DTE is actually buildable today—e.g. a **Honey Notes / Password / Seed Vault** (structured Markdown notes, key-value secrets, BIP-39 seeds)—before ever attempting full multimedia DTEs.
- **Law note:** Standard Pyxis vaults must still satisfy Vault Law 5 ("wrong password fails"). Honey Mode would have to be a separate, explicitly opt-in format/extension with its own documented threat model so normal vaults never lose tamper/wrong-password detection.

---

## Air-Gap & Hardware Magic

### 1. Phone-as-Auditor: Verify pyxisOS on Any Untrusted PC
- **Problem:** C4's TPM-sealed phrase proves the stick is genuine on PCs already enrolled with that TPM, but not on a brand-new or borrowed PC.
- **Idea:** Before the unlock screen, pyxisOS displays a QR code containing a TPM attestation quote (signed PCR 7 + PCR 11 + fresh nonce). The offline Android Pyxis app scans the screen, verifies the quote against the pinned pyxisOS PCR-signing public key, and confirms whether the running boot is genuine pyxisOS before the user types their passphrase.
- **Why it fits:** Reuses the Android app (zero `INTERNET` permission) and C4's signed PCR 11 policy chain to turn a phone into a portable hardware verifier.

### 2. Optical Air-Gap Bridge (Animated Fountain-Code QR Transfer)
- **Problem:** Moving a single note, ID scan, or photo between an air-gapped pyxisOS session and Android Pyxis currently requires a physical USB transfer (and pyxisOS forbids plaintext export, `LAW-03.5`).
- **Idea:** Stream encrypted `PXSF` payloads (or post-quantum wrapped blobs) over animated fountain-code QR loops (RaptorQ / Luby-transform) between the phone camera/screen and the laptop screen/webcam, reconstructing and decrypting directly in RAM.
- **Why it fits:** Zero cables, zero USB attack surface (`LAW-03.7`), zero radios (`LAW-05.1`), and zero plaintext on disk (`LAW-02.3`).

### 3. Physical "Pull-Cord" Dead-Man Tether
- **Problem:** Users in sensitive environments want an instant, unmistakable physical kill-switch if they step away or someone grabs the laptop.
- **Idea:** Pair any cheap USB stick or YubiKey on a wrist lanyard as a presence tether. Leveraging pyxisOS's existing device-removal panic trigger (`LAW-05.3`), yanking the tether immediately `SIGKILL`s the UI, wipes RAM via `init_on_free=1`, tears down mounts, drops caches, re-blocks USB, and snaps back to the unlock screen in milliseconds.
- **Why it fits:** Mostly a thin UX and `pyxis-sysd` watch mode on top of panic lock already proven in the QEMU gate.

---

## Cryptographic Superpowers

### 4. Rollback-Detecting Vaults
- **Problem:** As noted in [ROADMAP.md](ROADMAP.md) §6, Pyxis detects tampering inside `vault.pxc` (Vault Laws 2–3), but cannot detect someone replacing the entire vault folder with an older snapshot.
- **Idea:** Bind the vault's monotonic superblock generation counter into a tiny TPM-sealed receipt on pyxisOS (alongside the C4 phrase) or a counter synced via QR/NFC with the Android app. On unlock, warn plainly if the vault on disk is older than the last closed generation (*"generation 41 on stick, last seen generation 44 — possible rollback or stale copy"*).
- **Why it fits:** Closes the last major offline integrity gap without needing cloud servers or TPM NV writes (`LAW-00.5`).

### 5. Shamir Split-Custody Estate Kits (M-of-N Recovery Cards)
- **Problem:** A single printable Recovery Key (Header v3 Slot `2`) is all-or-nothing: storing it in one place risks loss or theft.
- **Idea:** Split the 256-bit recovery secret using Shamir's Secret Sharing into *M*-of-*N* checksummed shares (e.g., 2-of-3 or 3-of-5) for family, a lawyer, or separate safes. Render printable QR + Crockford Base32 recovery cards directly in RAM (or save as an encrypted PDF inside the vault). Fewer than *M* shares reveal zero bits.
- **Why it fits:** Builds cleanly on Header v3's existing Crockford Base32 + checksum recovery design and answers real-world inheritance/disaster recovery.

### 6. Shadow / Duress Vaults Inside `vault.pxc`'s Dummy Pages
- **Problem:** Plausible deniability in traditional block-encryption tools (e.g., VeraCrypt hidden volumes) is fragile because outer-volume writes can silently overwrite hidden data.
- **Idea:** `vault.pxc` already pads unused capacity with cryptographically indistinguishable AEAD dummy pages. Explore a second hidden superblock/index (or duress password slot) interleaved across the container's page space, or a duress password on pyxisOS that opens a convincing decoy vault and optionally wipes the real TPM phrase so the stick appears ordinary.
- **Caveat:** Needs careful cryptographic and usability design (per [ROADMAP.md](ROADMAP.md) §7) to avoid false promises or accidental clobbering.

---

## Everyday UX

### 7. 100% Offline, In-RAM Local AI Search & OCR
- **Problem:** Large encrypted photo and PDF archives are hard to navigate without cloud search indexing.
- **Idea:** An optional, strictly offline pure-Rust (`candle`/ONNX) OCR + compact vision/text embedding pass running entirely in RAM, storing the resulting index **encrypted inside `vault.pxc`**. Search `Ctrl+K` for *"passport"*, *"tax form 2024"*, or *"beach sunset"* across photos and scanned PDFs with zero cloud calls and zero disk plaintext.
- **Why it fits:** Turns Pyxis from a cold-storage safe into a private, searchable replacement for cloud photo/document libraries.

### 8. Live "Proof-of-Laws" Security HUD Inside pyxisOS
- **Problem:** Most of pyxisOS's hardest engineering (`dm-verity`, `toram`, shim + MOK, TPM PCR 7/11, USBGuard, `nftables` drop policy, swap=0, core=0, `mlock`) is invisible to the user.
- **Idea:** Add a live **"Attestation / Shield"** drawer inside pyxisOS displaying real-time kernel and hardware proof of active OS and Vault laws: verified root hash, boot-stick detached status, TPM phrase seal state, `mlock` status, blocked USB device events, `nftables` drop counters, and panic-lock readiness.
- **Why it fits:** Makes the security posture tangible, auditable at a glance, and immediately compelling in demos.

---

## High-Leverage Pairings
- **Ecosystem standout:** **#1 (Phone-as-Auditor)** + **#2 (Optical Air-Gap Bridge)** connect Pyxis desktop, Android, and pyxisOS into a zero-radio, zero-cable security ecosystem.
- **Daily-driver standout:** **#7 (Offline In-RAM OCR & Semantic Search)** makes living inside an encrypted vault genuinely pleasant at thousands of files.

---

## "I Have a Dream" (Near-Impossible Moonshots)

### 9. The Zero-Linux "Pyxis Unikernel" (Mathematically Proven Bare-Metal OS)
- **The dream:** Drop Linux, systemd, glibc, Mesa, GTK, Cage, and `libmpv` entirely. Ship a single ~15 MB bare-metal Rust image (or `seL4` microkernel + pure-Rust userspace) that boots straight from UEFI into a GPU framebuffer in under 0.5 seconds, with pure-Rust USB/FAT/exFAT/media/PDF decoders and a machine-checked formal proof (Verus/Kani/seL4) that no decrypted byte can ever reach a block-device write instruction.
- **Why it's near-impossible:** Writing reliable consumer GPU, touchpad, USB-C, and audio drivers from scratch is a decade-long OS project—but the entire Trusted Computing Base would fit in one human's head.

### 10. Pyxis Silicon: Open-Hardware Pocket "Vault Deck" With a Physical RAM Kill-Switch
- **The dream:** A palm-sized open-hardware RISC-V/FPGA device with an inspectable bitstream, OLED screen, thumb keyboard, and zero Wi-Fi/Bluetooth/mic/cellular silicon physically soldered onto the board. Keys and decrypted buffers live strictly in on-die SRAM (never external DRAM), and a physical mechanical switch literally cuts power to the SRAM rail—an instantaneous, physics-enforced panic lock that defeats cold-boot attacks in microseconds.
- **Why it's near-impossible:** Custom PCB engineering, open-silicon video decoding performance, supply chain, enclosures, and hardware manufacturing at scale.

### 11. Mathematically Invisible "Oblivious Vaults" (Path-ORAM `vault.pxc` + VDF Time-Lock Capsules)
- **The dream:** Eliminate even access-pattern leakage from `vault.pxc` via a Path-ORAM container engine (every read shuffles and re-encrypts a random tree path of pages so reads, writes, deletes, and idle opens are mathematically indistinguishable even to an adversary capturing every disk sector). Pair with Verifiable Delay Function (VDF) time-lock capsules that make specific vault files mathematically un-decryptable—even by the owner under coercion—until *N* days or years of sequential computation elapse.
- **Why it's near-impossible:** Path-ORAM's ~10×–40× write amplification is brutal on USB flash wear and 4K video streaming, and long-horizon VDF timing calibration against future ASICs remains an open research problem.

### 12. Physically Unclonable Vault Sticks (Silicon-Fingerprint PUF Key Binding)
- **The dream:** Bind a Pyxis vault's master key to a Physical Unclonable Function (PUF) derived from the microscopic, random analog manufacturing defects of the physical USB/SD chip itself (NAND flash analog read-retry noise or an embedded SRAM PUF + fuzzy extractor). Even a perfect bit-for-bit forensic clone of the stick *plus* the real password fails to unlock unless running on the original physical silicon.
- **Why it's near-impossible:** Commodity USB flash controllers hide raw NAND analog behavior behind FTL firmware, so doing this reliably requires custom open-firmware USB controllers or dedicated PUF hardware—and aging/temperature drift makes fuzzy extractors finicky.

### 13. Air-Gapped `ZK-Vault`: Prove What's Inside Without Exporting a Single Byte
- **The dream:** Embed an offline zero-knowledge proof engine (zk-SNARK / Halo2 / zkVM) inside `pyxisOS` over `vault.pxc`. Generate proofs about signed documents or C2PA-signed photos inside the vault (e.g., *"this passport proves I'm over 21 from Country X"* or *"this redacted image is an authentic crop of a camera-signed photo held before date T"*) entirely in RAM and beam out only a QR proof—so plaintext never even has to leave the vault to prove facts to the outside world.
- **Why it's near-impossible:** Heavy proving memory/CPU cost inside a 4 GB `toram` LiveUSB, plus broad ecosystem verifier/standard adoption (e-passports, C2PA, signed bank statements) is still emerging.
