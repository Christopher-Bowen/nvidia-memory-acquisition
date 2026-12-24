"""Acquisition-specific fields alongside the separately installed analysis tables."""
from nvforensics.rm import tables


class RmTables(tables.RmTables):
    def __init__(self, tag, chip=None, path=None):
        super().__init__(tag, chip=chip, path=path)
        doc = tables.load(tag) if path is None else tables.load_path(path, tag)
        self.rmread = doc.get("rmread")
