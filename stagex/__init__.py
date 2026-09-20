"""STAGEX — staged, verified migration/backup tool.

A checklist-enforcing tool, not a model: every stage is deterministic, writes a
manifest, and the next stage refuses to run without that manifest on disk.
Only the final `report` stage may narrate in natural language.
"""
__version__ = "1.0.0"
