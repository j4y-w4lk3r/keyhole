import json
from pathlib import Path

from manim import DOWN, LEFT, ORIGIN, RIGHT, UP, Scene, Text, RoundedRectangle, VGroup

FONT = "JetBrainsMono Nerd Font"
INK = "#e8e8e8"
QUIET = "#9a9a9a"
ACTIVE = "#3d6fbf"
CARD = "#1e1e1e"


class OpenVault(Scene):
    def construct(self):
        self.camera.background_color = "#141414"
        beats = json.loads((Path(__file__).parent / "beats.json").read_text())
        for beat in beats:
            self.clear()
            phase = Text(beat["phase"], font=FONT, font_size=22, color=ACTIVE)
            icon = Text(beat["icon"], font=FONT, font_size=70, color=ACTIVE)
            title = Text(beat["title"], font=FONT, font_size=36, color=INK)
            sentence = self.wrapped(beat["say"], 42)
            left = VGroup(phase, icon, title, sentence).arrange(DOWN, aligned_edge=LEFT, buff=0.28)
            rows = VGroup()
            for number, text, hot in beat["lines"]:
                label = Text(
                    f"{number:>4}  {text}" if number else text,
                    font=FONT,
                    font_size=16,
                    color=INK if hot else QUIET,
                )
                pad = RoundedRectangle(
                    width=max(label.width + 0.4, 8.2),
                    height=0.42,
                    corner_radius=0.06,
                    stroke_width=0,
                    fill_color="#243044" if hot else CARD,
                    fill_opacity=1,
                )
                label.move_to(pad)
                rows.add(VGroup(pad, label))
            rows.arrange(DOWN, aligned_edge=LEFT, buff=0.08)
            header = Text(beat["file"], font=FONT, font_size=18, color=QUIET)
            card_body = VGroup(header, rows).arrange(DOWN, aligned_edge=LEFT, buff=0.2)
            card = RoundedRectangle(
                width=card_body.width + 0.5,
                height=card_body.height + 0.45,
                corner_radius=0.1,
                color="#3a3a3a",
                fill_color=CARD,
                fill_opacity=1,
                stroke_width=2,
            )
            card_body.move_to(card)
            right = VGroup(card, card_body)
            page = VGroup(left, right).arrange(RIGHT, buff=0.55, aligned_edge=UP)
            if page.width > 13.4:
                page.scale(13.4 / page.width)
            page.move_to(ORIGIN)
            self.add(page)
            self.wait(beat["seconds"])

    def wrapped(self, text, width):
        words = text.split()
        lines = []
        current = ""
        for word in words:
            trial = word if not current else f"{current} {word}"
            if len(trial) > width and current:
                lines.append(current)
                current = word
            else:
                current = trial
        if current:
            lines.append(current)
        return VGroup(
            *[Text(line, font=FONT, font_size=22, color="#d0d0d0") for line in lines]
        ).arrange(DOWN, aligned_edge=LEFT, buff=0.08)
