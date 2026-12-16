from bisect import bisect_right
import struct

from p0916_arm_calls import Exec, imm12, signed


def load_view(path):
    e = Exec(path)
    plt=e.sections['.plt']
    slots={}
    words={}
    for section,index,addr,kind,name in e.imports():
        if section!='.rel.plt' or kind!=22:
            continue
        stub=plt[3]+20+index*12
        a,b,c=struct.unpack('<III',e.at(stub,12))
        assert a&0xfffff000==0xe28fc000 and b&0xfffff000==0xe28cc000 and c&0xfffff000==0xe5bcf000
        resolved=stub+8+imm12(a&0xfff)+imm12(b&0xfff)+(c&0xfff)
        assert addr==resolved,(name,hex(addr),hex(resolved))
        slots[stub]=name
        words[name]=(stub,addr)

    symbols=e.symbol_table(e.sections['.dynsym'])
    funcs=sorted((value&~1,size,name) for name,value,size,info,idx in symbols
                 if idx and size and (info&15)==2 and e.in_exec(value&~1))
    addrs=[f[0] for f in funcs]
    def near(value):
        i=bisect_right(addrs,value)-1
        if i>=0:
            start,size,n=funcs[i]
            if start<=value<start+size:
                return n+(' + '+hex(value-start) if value!=start else '')
        return ''
    def arm(a):
        x=e.word(a)
        if x is None:
            return 'unmapped'
        c=x>>28
        cond=('eq','ne','cs','cc','mi','pl','vs','vc','hi','ls','ge','lt','gt','le','','?')[c]
        rd, rn, rm=(x>>12)&15,(x>>16)&15,x&15
        if x&0xffffff00==0xe12fff00:
            return f'bx/blx r{rm}'
        if (x&0x0e000000)==0x0a000000:
            v=a+8+(signed(x&0xffffff,24)<<2)
            op='bl' if x&(1<<24) else 'b'
            return f'{op}{cond} {v:#x} {slots.get(v,near(v))}'
        if x&0xffff0000==0xe92d0000:
            return 'push '+','.join(f'r{r}' for r in range(16) if x&(1<<r))
        if x&0xffff0000==0xe8bd0000:
            return 'pop '+','.join(f'r{r}' for r in range(16) if x&(1<<r))
        if x&0x0ff00000 in (0x03000000,0x03400000):
            name='movt' if x&(1<<22) else 'movw'
            value=((x>>4)&0xf000)|(x&0xfff)
            return f'{name}{cond} r{rd}, {value:#x}'
        if (x&0x0c000000)==0 and ((x>>21)&15) in (0,1,2,4,5,8,9,10,11,12,13,14,15):
            ops={0:'and',1:'eor',2:'sub',4:'add',5:'adc',8:'tst',9:'teq',10:'cmp',11:'cmn',12:'orr',13:'mov',14:'bic',15:'mvn'}
            op=ops[(x>>21)&15]
            operands=f'#{imm12(x&0xfff):#x}' if x&(1<<25) else f'r{rm}'+(f'(shift={((x>>4)&255):x})' if (x>>4)&255 else '')
            regs=f'r{rd}, r{rn}' if op not in ('mov','mvn','tst','teq','cmp','cmn') else f'r{rn}' if op in ('tst','teq','cmp','cmn') else f'r{rd}'
            return f'{op}{cond} {regs}, {operands}'
        if (x&0x0e000000)==0x04000000:
            offset=x&0xfff
            delta=offset if x&(1<<23) else -offset
            op='ldr' if x&(1<<20) else 'str'
            if x&(1<<22):
                op+='b'
            if rn==15 and op=='ldr' and x&(1<<24):
                literal=e.word(a+8+delta)
                label=slots.get(literal,near(literal)) if literal is not None else ''
                return f'{op}{cond} r{rd}, [pc, #{delta:#x}] lit={literal:#x} {label}' if literal is not None else op
            return f'{op}{cond} r{rd}, [r{rn}, #{delta:#x}]'
        return f'insn {x:08x}'
    return {"e": e, "slots": slots, "words": words, "symbols": symbols, "arm": arm, "near": near, "imm12": imm12}
