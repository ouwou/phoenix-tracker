"""The files in the client's embedded asset table, apart from the
translation files that locales.txt covers. The table is the one
`i18n.table` reads: entries of (name, index) sorted by name."""

import i18n


def read(reader):
    """Asset names, or None if the build has no asset table."""
    found = i18n.table(reader.code)
    if found is None:
        return None
    return sorted(name for name, _ in found[0] if not i18n.SLOTS.fullmatch(name.encode()))
