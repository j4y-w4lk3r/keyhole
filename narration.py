#!/usr/bin/env python3
"""Speak the Keyhole tour and write the timing both animations share."""

import json
import subprocess
import wave
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PIPER = ROOT / "voice" / "piper" / "piper"
MODEL = ROOT / "voice" / "en_US-lessac-medium.onnx"
AUDIO = ROOT / "audio"
AUDIO.mkdir(exist_ok=True)

# Icons are private-use codepoints in JetBrainsMono Nerd Font.
BEATS = [
    {
        "id": "shelf",
        "phase": "Opening",
        "title": "The shelf",
        "icon": "\uf187",
        "file": "the shelf directory",
        "say": "A shelf is only a directory of sealed boxes. Vault one age, vault two age, and a version number. This storage never learns a password.",
        "lines": [
            ["", "vault.1.age", False],
            ["", "vault.2.age", False],
            ["", "version", True],
        ],
    },
    {
        "id": "pull",
        "phase": "Opening",
        "title": "Pull",
        "icon": "\uf019",
        "file": "src/main.rs:151",
        "say": "Pull copies the newest box onto this laptop. The pull command reads those bytes. It does not open them.",
        "lines": [
            ["151", 'let Some(rev) = shelf.fetch()? else {', True],
            ["155", "memory.check(&shelf_path, rev.version, flags.accept_older)?;", False],
            ["156", "open_trust()?.verify_detached(&rev.bytes, &rev.signature)?;", False],
            ["160", "memory.note(&shelf_path, rev.version)?;", False],
        ],
    },
    {
        "id": "version",
        "phase": "Opening",
        "title": "Remembered version",
        "icon": "\uf1da",
        "file": "src/highwater.rs:56",
        "say": "This laptop remembers the highest version it has seen. If the shelf offers an older number, pull stops. The shelf does not hold that record.",
        "lines": [
            ["55", "let seen = self.highest(shelf)?;", False],
            ["56", "if offered < seen && !accept_older {", True],
            ["58", '"shelf went backwards:', False],
            ["", ' this machine has seen version {seen}, shelf offered {offered}."', False],
        ],
    },
    {
        "id": "signature",
        "phase": "Opening",
        "title": "Signature",
        "icon": "\uf5b7",
        "file": "src/trust.rs:183",
        "say": "The signature is checked before age runs. Keyhole asks pinned GnuPG, and it accepts the signature only when the fingerprint is one you pinned.",
        "lines": [
            ["176", "let Some(fpr) = validsig_fingerprint(&status) else {", False],
            ["177", '    return Err("signature rejected".into());', False],
            ["183", "if !allowed.iter().any(|item| item.eq_ignore_ascii_case(&fpr)) {", True],
            ["185", '    "signature is from {fpr}, which is not a pinned signer"', False],
        ],
    },
    {
        "id": "stanzas",
        "phase": "Opening",
        "title": "Stanzas",
        "icon": "\uf084",
        "file": "src/lib.rs:37",
        "say": "Age does not write the recipient name in the header. Load counts the recipient stanzas. If that count does not match the list inside the vault, load refuses a hidden recipient.",
        "lines": [
            ["33", "let stanzas = ageio::x25519_stanza_count(&age_bytes)?;", False],
            ["37", "if stanzas != vault.recipients().len() {", True],
            ["39", '"age header has a different number of recipients than the vault lists."', False],
        ],
    },
    {
        "id": "decrypt",
        "phase": "Opening",
        "title": "Decrypt",
        "icon": "\uf09c",
        "file": "src/ageio.rs:16",
        "say": "Only then does pinned age decrypt those same bytes. The identity file must be mode six hundred, and owned by you.",
        "lines": [
            ["15", "pub fn decrypt_bytes(identity: &Path, age_bytes: &[u8])", False],
            ["", "    -> Result<Vec<u8>, String> {", False],
            ["16", "    crate::harden::check_identity(identity)?;", True],
        ],
    },
    {
        "id": "screen",
        "phase": "Opening",
        "title": "Screen",
        "icon": "\uf108",
        "file": "src/reveal.rs:51",
        "say": "Get shows the secret on the alternate screen. When you press Enter, it hides. A pipe still receives the secret, on purpose.",
        "lines": [
            ["45", "let _screen = AltScreen::enter()?;", False],
            ["51", r'writeln!(out, "\nPress Enter to hide.").map_err(|e| e.to_string())?;', True],
        ],
    },
    {
        "id": "write",
        "phase": "Writing",
        "title": "Append the version",
        "icon": "\uf0c7",
        "file": "src/highwater.rs:46",
        "say": "A write goes the other way. The server refuses a push without the bearer token. After a good push, the new version is appended. The file is not rewritten, so an append-only flag can protect it.",
        "lines": [
            ["44", "    .write(true)", False],
            ["45", "    .create(true)", False],
            ["46", "    .append(true)", True],
            ["47", "    .mode(0o600)", False],
        ],
    },
    {
        "id": "later",
        "phase": "Not built yet",
        "title": "What comes next",
        "icon": "\uf254",
        "file": "not in the binary",
        "say": "The next program is a daemon that stays unlocked, then locks itself when you are idle. The browser extension comes after that. It may ask for one site, after you confirm.",
        "lines": [
            ["", "idle lock in memory", True],
            ["", "then one confirmed site", False],
        ],
    },
]


def speak(text: str, dest: Path) -> None:
    subprocess.run(
        [
            str(PIPER),
            "--model",
            str(MODEL),
            "--length_scale",
            "1.15",
            "--sentence_silence",
            "0.3",
            "--output_file",
            str(dest),
        ],
        input=text.encode(),
        check=True,
        cwd=PIPER.parent,
        env={**dict(**{k: v for k, v in __import__("os").environ.items()}), "LD_LIBRARY_PATH": str(PIPER.parent)},
    )


def duration(path: Path) -> float:
    with wave.open(str(path)) as wav:
        return wav.getnframes() / wav.getframerate()


def main() -> None:
    pieces = []
    for index, beat in enumerate(BEATS, start=1):
        wav = AUDIO / f"{index:02d}-{beat['id']}.wav"
        speak(beat["say"], wav)
        beat["seconds"] = round(duration(wav), 3)
        pieces.append(wav)
        print(f"{beat['id']:10} {beat['seconds']:6.2f}s")
    concat = AUDIO / "concat.txt"
    concat.write_text("".join(f"file '{piece}'\n" for piece in pieces))
    narration = AUDIO / "narration.wav"
    subprocess.run(
        ["ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", str(concat), "-c", "copy", str(narration)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    public = ROOT / "motion" / "public"
    public.mkdir(exist_ok=True)
    subprocess.run(["cp", str(narration), str(public / "narration.wav")], check=True)
    (ROOT / "manim" / "beats.json").write_text(json.dumps(BEATS, indent=2) + "\n")
    lines = ["export const beats = ["]
    for beat in BEATS:
        lines.append("  {")
        for key in ("id", "phase", "title", "icon", "file", "say"):
            lines.append(f"    {key}: {json.dumps(beat[key])},")
        lines.append(f"    seconds: {beat['seconds']},")
        lines.append("    lines: [")
        for number, text, hot in beat["lines"]:
            lines.append(f"      {{n: {json.dumps(number)}, text: {json.dumps(text)}, hot: {str(hot).lower()}}},")
        lines.append("    ],")
        lines.append("  },")
    lines.append("] as const;")
    lines.append("export type Beat = (typeof beats)[number];")
    (ROOT / "motion" / "src" / "beats.ts").write_text("\n".join(lines) + "\n")
    print(f"narration {duration(narration):.1f}s")


if __name__ == "__main__":
    main()
