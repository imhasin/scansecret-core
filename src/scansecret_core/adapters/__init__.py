"""Everything source-specific: turning a real thing being scanned - an SMB
share, a local directory tree, an SNMP agent's MIB tree - into a stream of
``(FileCtx, bytes)`` pairs the ``detectors`` engine can classify and scan,
plus the byte-level format decoders (PDF/Office/image/OLE/binary-strings)
those walkers and ``detectors.engine.Engine.scan_bytes`` both call into.

- ``formats`` - format sniffing and text/metadata extraction (dependency-free
  except optional ``pypdf``/``Pillow``, both lazily imported).
- ``smb`` - SMB share enumeration and file walking (optional ``impacket``
  dependency: install with ``scansecret-core[smb]``).
- ``filesystem`` - local directory tree walking (no extra dependency).
- ``snmp`` - generic SNMP GETBULK/GETNEXT OID-subtree walking (optional
  ``pysnmp`` dependency: install with ``scansecret-core[snmp]``).

Each walker module is importable on its own without pulling in the others'
optional dependencies - ``formats``/``filesystem`` have none, ``smb``/``snmp``
only import ``impacket``/``pysnmp`` inside the functions that need them.
"""
