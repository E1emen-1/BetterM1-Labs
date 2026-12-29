"""HOSTED-03: build ELF, verify and package a matched f2 pair, or decode LCDFAT."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import struct
import sys
import zipfile
import zlib

HERE = Path(__file__).resolve().parent
CDC = HERE.parent / 'cdc_physical'
ROOT = HERE.parents[1]
SDK = ROOT.parent / 'BetterM1-SDK'
YL = ROOT.parent / 'YILoader'
REPORT = 0x415ee000
OLD = 0xe92d4010
ERRORS = ('ok', 'entry mismatch', 'mode active', 'delay', 'text conflict',
          'pre heartbeat', 'plug timeout', 'link changed', 'post heartbeat',
          'hook changed', 'tick or CPSR', 'resource conflict', 'prepare failed',
          'CDC error', 'isolated')
STAGES = ('not entered', 'wait', 'plug', 'prepare', 'init', 'poll', 'stop',
          'release', 'returned', 'isolated')
ISOLATION = (None, 'owner or clock loss', 'DCD stop failed', 'release failed')


def build(out, tag):
    from app import build as app
    args = argparse.Namespace(cc=os.environ.get('ARM_GCC', 'arm-none-eabi-gcc'),
                              sdk=SDK, yiloader=YL, out_dir=out, vid=0xfffe,
                              pid=0x0cdc, run_ms=30000, oneshot=False, gated=False)
    app.build(args, active_tag=tag)
    test = (out/'TEST.ELF').read_bytes()
    phoff = struct.unpack_from('<I', test, 28)[0]
    _, pos, va, _, size = struct.unpack_from('<5I', test, phoff+32)
    if va != REPORT or size < 252 or struct.unpack_from('<2I', test, pos) != (0x33475355, tag):
        raise ValueError('missing HOSTED-03 report or tag at RW base')
    return test


def package(out, tag, test):
    import pair
    import check_active
    lab = pair.lab
    lab.out = out
    src = ROOT/'src'
    sd, fat, elf = SDK/'bsp/sd', SDK/'middleware/fatfs', SDK/'middleware/elf'
    ff = SDK/'third_party/fatfs/source'
    sources = [src/'boot02_entry.S', src/'lab2d_storage.c', CDC/'loader.c', YL/'hosted/invoke.S',
               src/'lab2d_string.c', sd/'src/blockdev.c', sd/'src/sd_poll.c', fat/'diskio.c',
               ff/'ff.c', elf/'elf_loader.c', HERE.parent/'usb_gate/gate.c']
    flags = ['-I'+str(d) for d in (SDK/'bsp/include', sd/'include', fat/'include', ff, elf,
                                   YL/'module', SDK/'bsp/usb/board/include')]
    flags += ['-T', CDC/'loader.ld', '-DD_FATFS', '-DBETTERM1_FATFS_READONLY=1',
              '-DHOST_REPORT', '-DHOSTED_DIAG', '-DHOSTED_ACTIVE', '-DUSB_GATE_REPORT',
              '-Wl,--wrap=d_fat_run', f'-DLC_RUN_TAG={tag}u', f'-DD_ELF_SIZE={len(test)}u',
              f'-DD_ELF_CRC={zlib.crc32(test)}u', f'-DD_EXPECTED={pair.PROBE}u',
              '-mno-unaligned-access', '-ffunction-sections', '-fdata-sections',
              '-Wl,--gc-sections', '-Wl,--undefined=__aeabi_uidiv', '-lgcc']
    raw, symbols = lab.build('loader', sources, flags, allow_system_instructions=True)
    size, b = len(raw)+32, lab.b
    assert symbols['guest'] == pair.RW and symbols['_start'] == b.ENTRY
    assert symbols['__image_end'] == b.BASE+size == pair.BASE+65568 <= b.SAFE_BODY_END+1
    words = [b.MAGIC, b.VERSION, size, b.CACHED_BASE, b.CACHED_ENTRY, 0, b.FOR_F2, 0]
    words[5] = (-sum(words)-sum(struct.unpack(f'<{len(raw)//4}I', raw))) & 0xffffffff
    body = struct.pack('<8I', *words)+raw
    assert sum(struct.unpack(f'<{size//4}I', body)) & 0xffffffff == 0
    meta = dict(tag=tag, profile='active', hardware_verified=False, image_bytes=size,
                sha256=hashlib.sha256(body).hexdigest(), test_sha256=hashlib.sha256(test).hexdigest(),
                crc=zlib.crc32(test), size=len(test), report_address=REPORT)
    meta['tests'] = check_active.verify(pair, out, body, symbols, test, meta)
    meta['negative_reports'] = negatives(meta, (out/'MODEL-ONLY.bin').read_bytes())
    (out/'MANIFEST.json').write_text(json.dumps(meta, indent=2), encoding='utf8')
    (out/'M1PLUS.BIN').write_bytes(body)
    with zipfile.ZipFile(out/'active.zip', 'w', zipfile.ZIP_DEFLATED) as archive:
        for name in ('M1PLUS.BIN', 'TEST.ELF'):
            archive.write(out/name, name)


def decode(meta, data):
    if len(data) != 512:
        raise ValueError('report length')
    w = struct.unpack('<128I', data)
    tag = meta['tag']
    if (meta['profile'] != 'active' or not tag or sum(w) & 0xffffffff or
            w[:5] != (0x54414644, 1, 0, 0, tag) or
            not w[5] or not 0 < w[6] <= 65535 or not w[7] == w[8] == w[30] or
            not 0 < w[30] <= 1024 or not w[9] or w[10] or not 0 < w[13] < 1200000 or
            w[16:20] != (meta['crc'], meta['size'], 0, 3) or
            w[24:30] != (0, meta['size'], 0, 2, 0x015e4000, 2) or
            w[31:36] != (0, 0x32475845, 1, 0x454c4601, 1)):
        raise ValueError('host status, checksum or binding')
    g = w[64:127]
    if (g[:2] != (0x33475355, tag) or not 0x415f2000 <= g[2] <= 0x415f4000 or g[2] % 8 or
            g[12] >= len(ERRORS) or g[13] > 2000 or g[8] > 1 or g[14] > 1 or
            max(g[16], g[17], g[23]) > 511 or max(g[34:36]) > 5 or g[41] > 5 or
            g[50] >= len(STAGES) or g[52] > 480000 or g[18] > g[52]//8 or
            max(g[55:57]) > 1 or g[62] >= len(ISOLATION)):
        raise ValueError('invalid active layout')

    def beat(i):
        start, rc, tick, seen, waits = g[i:i+5]
        if seen > 1 or waits > 200 or (rc and (seen or waits)) or (seen and waits == 200):
            raise ValueError('invalid callback')
        return dict(post_rc=rc, ack=bool(seen), waits=waits,
                    observed_ticks=(tick-start) & 0xffffffff if seen else None)

    def usb(i):
        return dict(main=hex(g[i]), phy=hex(g[i+1]), vdma=hex(g[i+2]), activity=hex(g[i+3]))

    pre, post = beat(24), beat(29)
    restored = g[10:12] == (OLD, OLD) and g[15] == 19
    if g[35] == 5 and not (g[34] == 5 and not g[36] & 64 and g[37] & 0x7e == 0x7e and
            not (g[38] ^ g[36]) & 0x7e and g[39] in (0xb71b0010, 0xb71b0050) and
            g[40] < 12000000 and not g[41] and not g[42] & 0x30 and not g[44] and
            not g[45] and not g[46] & 0x34 and g[47] & 1 and not g[48] and not g[49]):
        raise ValueError('inconsistent board release')
    if not g[12] and not (g[8] and not g[3] and g[4:6] == (OLD, OLD) and
            g[6] == 1 and g[7]+g[14] == 1 and not g[9] and restored and not g[20] and
            not (g[16] | g[17] | g[23]) and
            pre['ack'] and post['ack'] and g[34:36] == (5, 5) and not g[41] and
            g[50] == 8 and not g[51] and g[52] and g[18] == g[52]//8 and not g[62]):
        raise ValueError('inconsistent success')
    board = dict(prepare=g[34], release=g[35], clocks=list(map(hex, g[36:39])),
                 timer_ctrl=hex(g[39]), timer_count=g[40], timer_fault=g[41],
                 initial=usb(42), exit=usb(46))
    return dict(tag=hex(tag), sp=hex(g[2]), diagnostic=ERRORS[g[12]], plugs=g[6], unplugs=g[7],
                installed=bool(g[8]), restored=restored, attached=bool(g[14]), wait_calls=g[13],
                before_flags=g[16], plug_flags=g[17], interval_flags=g[23], yields=g[18],
                end_tick=g[19], mode=g[20], plug_tick=g[21], poll_tick=g[22], pre=pre, post=post,
                board=board, stage=STAGES[g[50]], cdc_rc=g[51]-(1 << 32 if g[51] >> 31 else 0),
                polls=g[52], resets=g[53], setups=g[54], configured=bool(g[55]), dtr=bool(g[56]),
                rx=g[57], tx=g[58], bus=hex(g[59]), cx=hex(g[60]), vdma=hex(g[61]),
                isolation=ISOLATION[g[62]])


def negatives(meta, data):
    cases = [data[:-1], data[:-1]+bytes([data[-1] ^ 1])]
    for index, mask in [(2, 1), (4, 1), (16, 1), (17, 1), (28, 1), (34, 1), (35, 1),
                        (64, 1), (65, 1), (66, 1), (71, 1), (74, 1), (79, 1), (80, 1),
                        (81, 1), (82, 1), (87, 1), (91, 1), (96, 1),
                        (98, 1), (99, 1), (101, 64), (102, 64), (105, 1), (109, 1),
                        (111, 1), (113, 1), (114, 1), (115, 1), (119, 2), (126, 1)]:
        words = list(struct.unpack('<128I', data))
        words[index] ^= mask
        words[-1] = -sum(words[:-1]) & 0xffffffff
        cases.append(struct.pack('<128I', *words))
    for i, bad in enumerate(cases):
        try:
            decode(meta, bad)
        except ValueError:
            continue
        raise AssertionError(f'accepted corrupted report #{i}')
    return len(cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('build', help='build the guest ELF only')
    commands.add_parser('pair', help='rebuild guest, verify with model, package host and guest')
    decoder = commands.add_parser('decode')
    decoder.add_argument('manifest', type=Path)
    decoder.add_argument('report', type=Path)
    args = parser.parse_args()
    if args.command == 'decode':
        print(json.dumps(decode(json.loads(args.manifest.read_bytes()), args.report.read_bytes()), indent=2))
        return
    if not __debug__:
        parser.error('enable assertions')
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(CDC))
    tag = secrets.randbits(32) or 1
    out = ROOT/'out/usb-hosted-active'/f'{tag:08x}'
    out.mkdir(parents=True)
    for key in ('TMP', 'TEMP', 'TMPDIR'):
        os.environ[key] = str(out)
    test = build(out, tag)
    if args.command == 'pair':
        package(out, tag, test)
    print(out)


if __name__ == '__main__':
    main()
