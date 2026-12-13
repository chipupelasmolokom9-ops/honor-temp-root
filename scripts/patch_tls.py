import struct
import sys
from elftools.elf.elffile import ELFFile

path = sys.argv[1] if len(sys.argv) > 1 else 'build/uid0'
with open(path, 'r+b') as f:
    f.seek(0)
    e = ELFFile(f)
    phoff = e['e_phoff']
    entsize = e['e_phentsize']
    for i in range(e['e_phnum']):
        off = phoff + i * entsize
        f.seek(off)
        p_type = struct.unpack('<I', f.read(4))[0]
        if p_type == 7:  # PT_TLS
            f.seek(off)
            hdr = f.read(entsize)
            p_align = struct.unpack_from('<Q', hdr, 0x30)[0]
            p_vaddr = struct.unpack_from('<Q', hdr, 0x10)[0]
            print('PT_TLS old p_align=%#x p_vaddr=%#x' % (p_align, p_vaddr))
            if p_vaddr % 0x40:
                print('ERROR: vaddr not 64-byte aligned')
                sys.exit(1)
            f.seek(off + 0x30)
            f.write(struct.pack('<Q', 0x40))
            print('PT_TLS p_align patched to 0x40')
            break
    else:
        print('no PT_TLS segment')
        sys.exit(1)
