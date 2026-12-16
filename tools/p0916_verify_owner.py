from hashlib import sha256
import sys

from p0916_arm_view import load_view

ctx = load_view(sys.argv[1])
e, words = ctx["e"], ctx["words"]
assert sha256(e.data).hexdigest() == "7e9b8253a9f55a68c01f2562e6fe696d8ef76c2e3fb991cc2534ea2c3791c296"
assert words['_ZN4comm5Proxy7connectEv']==(0x116f34,0x2c1318)
calls=[(a,b) for a,b,op in e.a32_calls() if op=='bl']
assert [a for a,b in calls if b==0x116f34]==[0x122280,0x12c974,0x22cc98,0x23392c]
assert [a for a,b in calls if b==0x11d1e0]==[0x12c824,0x12c854,0x12c884,0x12c8b0,0x12c8dc,0x12c908,0x12c934,0x12c958,0x12c96c]
for address,value in {
    0x12c10c:0xe2801f69, # add r1, r0, #0x1a4
    0x12c120:0xe58d100c, # str r1, [sp, #12]
    0x12c16c:0xe2846e76, # add r6, r4, #0x760
    0x12c178:0xe286600c, # add r6, r6, #12
    0x12c1d4:0xe2840f66, # add r0, r4, #0x198
    0x12c2a8:0xe584376c, # str r3, [r4, #0x76c]
    0x12c970:0xe59d000c, # ldr r0, [sp, #12]
}.items():
    assert e.word(address)==value,(hex(address),hex(e.word(address)))
assert any(name=='.rel.dyn' and address==0x2c20a8 and kind==21 and sym=='_ZTVN7btstack17BluetoothServicesE'
           for name,_,address,kind,sym in e.imports())
print("Verified 4 proxy calls, 9 list inserts and owner pointer instructions.")
