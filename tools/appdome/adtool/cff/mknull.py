import sys, os, lief
binp, deflat, null = sys.argv[1:4]
r=lief.parse(deflat); cs=[s for s in r.segments if s.name=="__CFF"][0]
# AD_NULL_CAVE=copy: give the null baseline the same __CFF bytes (unreferenced by the original code) so that
# random input pointers that happen to point into the cave read identical memory in both binaries
content=bytes(cs.content) if os.environ.get("AD_NULL_CAVE")=="copy" else b"\x00"*cs.virtual_size
content+=b"\x00"*(cs.virtual_size-len(content))
b=lief.parse(binp); seg=lief.MachO.SegmentCommand("__CFF", list(content)); seg.init_protection=5; seg.max_protection=5; b.add(seg); b.write(null)
print(hex(cs.virtual_address), hex(cs.virtual_size))
