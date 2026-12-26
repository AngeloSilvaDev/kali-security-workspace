"""Isolated subprocess: static, bundled defensive indicators only."""

import json
import sys

import yara

RULES = r"""
rule TestFile_Marker {
    meta:
        description = "Benign antivirus test marker"
    strings:
        $marker = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $marker
}
rule ELF_File_Header {
    condition:
        uint32(0) == 0x464c457f
}
rule PE_File_Marker {
    condition:
        uint16(0) == 0x5a4d
}
"""
if __name__ == "__main__":
    rules = yara.compile(source=RULES)
    matches = rules.match(filepath=sys.argv[1], timeout=10)
    print(json.dumps([m.rule for m in matches]))
