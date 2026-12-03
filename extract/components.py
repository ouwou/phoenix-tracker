"""UI component types.

The code passes each GPUI view, entity and element type's name as a &str
(`mana_html::hosted::Switch`), for its debug labels and entity map. The
catalog is every such name under mana-html, the `components` modules of
mana-gpui and mana-foundation, and discord-desktop-kit.
"""

import re

TYPE = re.compile(r"(?:mana_html|mana_gpui::components|mana_foundation::components|discord_desktop_kit)"
                  r"(?:::[a-z_][a-z0-9_]*)*::[A-Z][A-Za-z0-9_]*")


def read(reader):
    """Lines of components.txt, or None if no name is found."""
    return sorted(s for s in reader.args() if TYPE.fullmatch(s)) or None
