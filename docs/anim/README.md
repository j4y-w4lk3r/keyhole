# Two narrated tours of the same path

Both films are about ninety seconds. They use the same nine beats, the same
sentences, and the same source lines. A local Piper voice (en_US lessac,
medium) speaks them. Nothing is sent to a speech service.

- Manim: `manim/open_vault.py`
- Motion Canvas: `motion/src/scenes/example.tsx`
- Speech and beat timings: `narration.py`

The editor is `cd motion && npm start`, then http://localhost:9000/.
`bash render.sh` rebuilds both pictures and attaches `audio/narration.wav`.
The editor has to be running first. Run `python3 narration.py` only when a
sentence changes; that rewrites the wav files and the beat timings.

```bash
mpv manim/media/videos/open_vault/1080p30/OpenVault-spoken.mp4
mpv motion/output/open-vault-spoken.mp4
```
