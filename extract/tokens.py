"""Design tokens from the client's token file.

The client carries its colour tokens as one JSON document in .rdata,
`{"themes": [{"id", "mode", "colors": {token: "#rrggbbaa"}}]}`, with the
tokens in sorted order. It parses the file into one table of packed
`0xRRGGBBAA` words per theme, a word per token in the file's order, so a
token's offset in the table is four times its index. Build 2498's slider
thumb loads `white`, token 748, from offset 0xbb0.
"""

import json
import re

THEMES = re.compile(rb'"themes": \[')
TEXT = re.compile(rb"[\x20-\x7e\r\n\t]")


def _documents(d):
    for m in THEMES.finditer(d):
        start = m.start()
        while start > m.start() - 0x10000 and TEXT.match(d, start - 1):
            start -= 1
        # The document can follow other text with no byte between them (a
        # Linux build has "no `themes` array{"), so try each brace before it.
        for brace in (i for i in range(start, m.start()) if d[i] == 0x7b):
            try:
                doc, _ = json.JSONDecoder().raw_decode(d[brace:brace + 0x1000000].decode("latin-1"))
            except ValueError:
                continue
            themes = doc.get("themes") if isinstance(doc, dict) else None
            if isinstance(themes, list) and themes and all(isinstance(t.get("colors"), dict) for t in themes):
                yield themes
                break


def read(reader):
    """Rows of tokens.json (token, offset, dark, light, tab-separated), or
    None unless exactly one token file has a dark and a light theme."""
    found = list(_documents(reader.code.d))
    if len(found) != 1:
        return None
    themes = {t.get("id"): t["colors"] for t in found[0]}
    dark, light = themes.get("dark"), themes.get("light")
    if dark is None or light is None or list(dark) != list(light):
        return None
    return [f"{name}\t{4 * i:#x}\t{dark[name]}\t{light[name]}" for i, name in enumerate(dark)]
