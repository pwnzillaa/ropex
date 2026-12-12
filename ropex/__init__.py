"""ropex - a ROP gadget finder and chain-crafting helper for OSED.

Ropex is a *helper*, not a chain builder: it parses gadget dumps, searches
gadgets by semantic effect, checks bad characters, does address/ASLR math, and
lint-checks a chain you author by hand. It never selects gadgets for a goal or
emits a chain on its own.
"""

__version__ = "0.1.0"
