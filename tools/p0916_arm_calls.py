from pathlib import Path
import struct
import sys

def signed(value,bits):
    return (value ^ (1<<(bits-1))) - (1<<(bits-1))

def imm12(i):
    byte=i & 255
    ror=((i>>8)&15)*2
    return ((byte>>ror)|(byte<<(32-ror))) & 0xffffffff

class Exec:
    def __init__(self,path):
        self.data=Path(path).read_bytes()
        assert self.data[:7]==b'\x7fELF\x01\x01\x01'
        e_type,machine,_,entry,phoff,shoff,flags,eh,phsize,phnum,shsize,shnum,shstrings = struct.unpack_from('<HHIIIIIHHHHHH',self.data,16)
        assert (machine,eh,phsize,shsize)==(40,52,32,40)
        self.entry=entry
        self.loads=[]
        for i in range(phnum):
            kind,offset,addr,_,size,_,flags,_=struct.unpack_from('<8I',self.data,phoff+i*phsize)
            if kind==1:
                assert offset+size<=len(self.data)
                self.loads.append((addr,offset,size,flags))
        self.sh=[struct.unpack_from('<10I',self.data,shoff+i*shsize) for i in range(shnum)]
        shstrings=self.bytes(self.sh[shstrings])
        self.sections={self.cstr(shstrings,s[0]): s for s in self.sh}

    def bytes(self,section):
        return self.data[section[4]:section[4]+section[5]]

    @staticmethod
    def cstr(strings,offset):
        end=strings.find(b'\0',offset)
        assert end>=offset
        return strings[offset:end].decode('ascii',errors='replace')

    def symbol_table(self,section):
        ents=self.bytes(section)
        strings=self.bytes(self.sh[section[6]])
        return [(self.cstr(strings,no), value,size,info,shndx)
                for no,value,size,info,_,shndx in struct.iter_unpack('<IIIBBH',ents)]

    def at(self,addr,n):
        for base,off,size,flags in self.loads:
            delta=addr-base
            if 0<=delta and delta+n<=size:
                return self.data[off+delta:off+delta+n]
        return b''

    def word(self,addr):
        data=self.at(addr,4)
        return struct.unpack('<I',data)[0] if len(data)==4 else None

    def in_exec(self,addr):
        return any(flags&1 and start<=addr<start+size for start,off,size,flags in self.loads)

    def vaddr(self, offset):
        for addr,off,size,_ in self.loads:
            if off<=offset<off+size:
                return addr+offset-off
        return None

    def imports(self):
        for name,sec in self.sections.items():
            if not name.startswith('.rel') or sec[1] not in (4,9):
                continue
            symbols=self.symbol_table(self.sh[sec[6]])
            for i,(addr,info,*_) in enumerate(struct.iter_unpack('<III' if sec[1]==4 else '<II',self.bytes(sec))):
                yield name,i,addr,info&255,symbols[info>>8][0]

    def a32_calls(self,section='.text', tails=False):
        sec=self.sections[section]
        for i,(word,) in enumerate(struct.iter_unpack('<I',self.bytes(sec))):
            pc=sec[3]+i*4
            c=word>>28
            if c!=15 and (word & 0x0f000000)==0x0b000000:
                yield pc,pc+8+(signed(word&0xffffff,24)<<2),'bl'
            elif c!=15 and tails and (word & 0x0f000000)==0x0a000000:
                yield pc,pc+8+(signed(word&0xffffff,24)<<2),'b'
            elif word&0xfe000000==0xfa000000:
                yield pc,pc+8+(signed(word&0xffffff,24)<<2)+((word>>23)&2),'blx'

    def exidx(self):
        sec=self.sections.get('.ARM.exidx')
        if sec is None:
            return []
        return [(sec[3]+8*i+signed(head&0x7fffffff,31),tail)
                for i,(head,tail) in enumerate(struct.iter_unpack('<II',self.bytes(sec)))]

def main(path):
    e=Exec(path)
    print('entry',hex(e.entry),'LOAD',[(hex(addr),hex(off),hex(size),flags) for addr,off,size,flags in e.loads])
    for name in ('.plt','.rel.plt','.text','.ARM.exidx','.dynsym','.symtab','.init_array','.ctors','.rodata'):
        if name in e.sections:
            print(name,'addr,off,len:',[hex(n) for n in e.sections[name][3:6]])
    it=list(e.imports())
    for row in it:
        if row[-1] in ('_ZN4comm5Proxy7connectEv','_ZN4comm5Proxy10disconnectEv'):
            print('proxy',row[:2],hex(row[2]),row[3:])
    print('relocation counts:',{s:sum(r[0]==s for r in it) for s in sorted({r[0] for r in it})})
    sec=e.sections['.plt']
    sample=[f'{x[0]:08x}' for x in struct.iter_unpack('<I',e.bytes(sec)[:104])]
    print('plt head',hex(sec[3]),' '.join(sample))
    for sample in (0x12c974,):
        print('donor callsite interpreted on target',hex(sample),hex(e.word(sample) or 0))
    ex=e.exidx()
    print('unwind',len(ex),[(hex(a),hex(b)) for a,b in ex[:5]])
    sym=e.sections.get('.symtab')
    if sym:
        info=e.symbol_table(sym)
        print('mapping symbols',sum(x[0] in ('$a','$t','$d') for x in info))
    print('main-related',[(name,hex(value),size) for name,value,size,info,idx in e.symbol_table(e.sections['.dynsym']) if 'BluetoothServices' in name or name in ('main','_start')][:40])

if __name__=='__main__':
    main(sys.argv[1])
