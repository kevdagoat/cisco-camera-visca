#!/usr/bin/env python3
"""Deframe Cisco Precision 60 DORIC provisioning capture and extract halley.pkg.

Observed framing in HC9.15.0.11 capture:
  - DORIC stream begins with handshake; embedded PKG starts at the first b'pkg\\0'.
  - After every 65,536 logical PKG bytes, the transport inserts the ten-byte
    continuation frame 84 80 07 00 01 08 01 84 80 00.
  - PKG file table records begin at relative offset 0x14d and end at 0x470.
"""
from pathlib import Path
import argparse, hashlib, json, struct, zlib
CHUNK=65536
FRAME=bytes.fromhex('84800700010801848000')

def parse_records(pkg:bytes):
    pos=0x14d; records=[]
    while pos < 0x470:
        n=pkg[pos]
        if n < 13 or pos+n > 0x470: break
        rec=pkg[pos:pos+n]
        off=int.from_bytes(rec[1:5],'big'); size=int.from_bytes(rec[5:9],'big'); flags=int.from_bytes(rec[9:13],'big')
        name=rec[13:].split(b'\0',1)[0].decode('utf-8','replace')
        records.append({'name':name,'offset':off,'size':size,'flags':flags})
        pos+=n
    if not records: raise ValueError('no PKG records parsed')
    return records

def validate_uimage(data:bytes):
    if data[:4] != bytes.fromhex('27051956'): return None
    vals=struct.unpack('>7I4B32s',data[:64])
    magic,hcrc,ts,size,load,entry,dcrc,osid,arch,typ,comp,name=vals
    h=bytearray(data[:64]);h[4:8]=b'\0'*4
    return {'name':name.rstrip(b'\0').decode(errors='replace'),'payload_size':size,
            'header_crc_ok':(zlib.crc32(h)&0xffffffff)==hcrc,
            'data_crc_ok':(zlib.crc32(data[64:64+size])&0xffffffff)==dcrc,
            'exact_size':len(data)==64+size}

def main():
    ap=argparse.ArgumentParser();ap.add_argument('capture',type=Path);ap.add_argument('outdir',type=Path)
    a=ap.parse_args();raw=a.capture.read_bytes();a.outdir.mkdir(parents=True,exist_ok=True)
    base=raw.find(b'pkg\0',0,4096)
    if base<0: raise SystemExit('PKG magic not found near start')
    logical=bytearray();rp=base;frames=[]
    while rp < len(raw):
        take=min(CHUNK,len(raw)-rp);logical+=raw[rp:rp+take];rp+=take
        if take<CHUNK:break
        if raw[rp:rp+len(FRAME)]==FRAME:
            frames.append(rp);rp+=len(FRAME)
        else:break
    records=parse_records(logical)
    pkg_len=max(r['offset']+r['size'] for r in records);pkg=bytes(logical[:pkg_len])
    (a.outdir/'halley.pkg').write_bytes(pkg)
    files=a.outdir/'pkg_files';files.mkdir(exist_ok=True)
    for r in records:
        data=pkg[r['offset']:r['offset']+r['size']]
        path=files/(r['name'].lstrip('/') or '_root');path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data)
        r['sha256']=hashlib.sha256(data).hexdigest();r['uimage']=validate_uimage(data)
    (a.outdir/'pkg_manifest.json').write_text(json.dumps(records,indent=2))
    with (a.outdir/'doric_chunk_headers.tsv').open('w') as f:
        f.write('after_chunk\traw_offset\theader_hex\n')
        for i,o in enumerate(frames,1):f.write(f'{i}\t0x{o:x}\t{FRAME.hex()}\n')
    print(f'PKG base raw=0x{base:x}, logical size={pkg_len}, frames removed={len(frames)}, raw tail={len(raw)-rp}')
    print('PKG sha256',hashlib.sha256(pkg).hexdigest())
    for r in records: print(f"{r['name']:<38} 0x{r['offset']:08x} {r['size']:9d}")
if __name__=='__main__':main()
