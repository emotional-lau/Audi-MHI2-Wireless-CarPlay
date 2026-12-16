from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
import struct
import sys

from p0916_arm_calls import Exec, imm12, signed

TARGET_SHA = '7e9b8253a9f55a68c01f2562e6fe696d8ef76c2e3fb991cc2534ea2c3791c296'
DISPATCH_ENTRY = 0x11f8ac
REPLY_BOUNDARY = 0x11f918
MATCHER = 0x12d1c4
ADDRESSBOOK_MATCHER = 0x1bc244
CALLBACK = 0x71000000
OWNER = 0x70000000
END_OF_LIST = OWNER + 0x778
SP = 0x70010000
STATUS_SLOT = SP + 0x10

@dataclass
class Fixture:
    executable: Exec
    service_ids: list[int]
    requested_type: int
    connectable: int
    aux_argument: int
    callback_return: int
    matchers: list[int] | None = None
    registers: list[int] = field(default_factory=lambda: [0] * 16)
    memory: dict[int, int] = field(default_factory=dict)
    calls: list[tuple[int, int, int]] = field(default_factory=list)
    zero: bool = False
    carry: bool = False

    def __post_init__(self):
        self.types_by_object = {}
        self.registers[4] = self.requested_type
        self.registers[6] = self.aux_argument
        self.registers[7] = 0x70020000 if self.service_ids else END_OF_LIST
        self.registers[8] = END_OF_LIST
        self.registers[9] = self.connectable
        self.registers[11] = 0xffffffff
        self.registers[13] = SP
        self.memory[STATUS_SLOT] = 0

        for index, service_type in enumerate(self.service_ids):
            node = 0x70020000 + 0x20 * index
            service = 0x70030000 + 0x20 * index
            vtable = 0x70040000 + 0x80 * index
            self.memory[node + 4] = node + 0x20 if index + 1 < len(self.service_ids) else END_OF_LIST
            self.memory[node + 0x0c] = service
            self.memory[service] = vtable
            self.memory[service + 4] = service_type
            self.memory[vtable + 0x30] = self.matchers[index] if self.matchers else MATCHER
            self.memory[vtable + 0x14] = CALLBACK
            self.types_by_object[service] = service_type

    def condition(self, cond):
        flags = {0: self.zero, 1: not self.zero, 2: self.carry, 3: not self.carry, 14: True}
        if cond not in flags:
            raise ValueError(f'unmodelled condition {cond}')
        return flags[cond]

    def execute(self):
        pc = DISPATCH_ENTRY
        for _ in range(400):
            if pc == REPLY_BOUNDARY:
                return self.calls, self.memory[STATUS_SLOT]

            r = self.registers
            if pc == CALLBACK:
                self.calls.append((self.types_by_object[r[0]], r[1], r[2]))
                r[0] = self.callback_return
                pc = r[14]
                continue

            if not (DISPATCH_ENTRY <= pc < REPLY_BOUNDARY or MATCHER <= pc <= MATCHER+16
                    or ADDRESSBOOK_MATCHER <= pc <= 0x1bc25c):
                raise ValueError(f'branch outside verified loop or matcher {pc:#x}')
            instruction = self.executable.word(pc)
            assert instruction is not None
            cond = instruction >> 28
            addr, pc = pc, pc + 4
            if not self.condition(cond):
                continue

            if instruction & 0x0FFFFFF0 == 0x012FFF30:  # BLX register
                target = r[instruction & 15]
                r[14] = pc
                pc = target
                continue
            if instruction & 0x0FFFFFF0 == 0x012FFF10:  # BX register
                pc = r[instruction & 15]
                continue
            if instruction & 0x0F000000 == 0x0A000000:  # B
                pc = addr + 8 + (signed(instruction & 0xffffff, 24) << 2)
                continue

            rd = (instruction >> 12) & 15
            rn = (instruction >> 16) & 15
            if instruction & 0x0FE00000 == 0x05800000:  # STR/LDR immediate positive pre-indexed
                ptr = r[rn] + (instruction & 0xfff)
                if instruction & 0x00100000:
                    r[rd] = self.memory[ptr]
                else:
                    self.memory[ptr] = r[rd]
                continue

            if instruction & 0x0C000000 == 0:
                code = (instruction >> 21) & 15
                if instruction & 0x02000000:
                    rhs = imm12(instruction & 0xfff)
                elif instruction & 0xff0 == 0:
                    rhs = r[instruction & 15]
                else:
                    raise ValueError(f'unmodelled shift at {addr:#x}')
                if code == 10:  # CMP
                    self.zero = r[rn] == rhs
                    self.carry = r[rn] >= rhs
                    continue
                if code == 13:  # MOV
                    r[rd] = rhs
                    continue
                if code == 4:  # ADD
                    r[rd] = (r[rn] + rhs) & 0xffffffff
                    continue
                if code == 2:  # SUB
                    r[rd] = (r[rn] - rhs) & 0xffffffff
                    continue
            raise ValueError(f'unmodelled ARM instruction {instruction:#010x} at {addr:#x}')
        raise ValueError('dispatch did not reach its reply boundary')

def main():
    path = Path(sys.argv[1])
    rom = Exec(path)
    assert sha256(rom.data).hexdigest() == TARGET_SHA
    symbols = rom.symbol_table(rom.sections['.dynsym'])
    base = next(value for name,value,size,info,idx in symbols
                if name == '_ZTVN7btstack20BluetoothServiceBaseE')
    assert rom.word(base + 8 + 0x30) == MATCHER
    assert rom.word(base + 8 + 0x14) == 0x12d15c
    assert rom.word(0x11f8c4) == 0xe5933030 and rom.word(0x11f8f0) == 0xe5933014

    tests = [
        ('missing', [2, 8], 0x4000, 1, 0, [], 0),
        ('present/on', [2, 0x4000, 8], 0x4000, 1, 0, [(0x4000, 1, 0x1234)], 0),
        ('present/off', [2, 0x4000, 8], 0x4000, 0, 0, [(0x4000, 0, 0x1234)], 0),
        ('callback errno', [0x4000], 0x4000, 1, 5, [(0x4000, 1, 0x1234)], 5),
        ('other type', [2, 0x4000], 2, 1, 0, [(2, 1, 0x1234)], 0),
        ('DSI iAP2 code selects exact type', [0x4000, 0x40000000], 0x40000000, 1, 0,
         [(0x40000000, 1, 0x1234)], 0),
        ('DSI iAP2 code skips a 0x4000 node', [0x4000], 0x40000000, 1, 0, [], 0),
    ]
    for title, ids, requested, enabled, error, expected, status in tests:
        calls, got_status = Fixture(rom, ids, requested, enabled, 0x1234, error).execute()
        assert (calls, got_status) == (expected, status), (title, calls, got_status)
        print(title, 'callback calls=',calls,'accumulated status=',got_status)
    print(f'PASS: {len(tests)} cases executed the P0916 dispatch loop and native type matcher offline.')

if __name__ == '__main__':
    main()
