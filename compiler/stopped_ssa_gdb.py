import bisect
import json
import os

import gdb


def image_base(artifact):
    matches = []
    for line in gdb.execute('info proc mappings', to_string=True).splitlines():
        parts = line.split(None, 4)
        if len(parts) != 5 or not parts[0].startswith('0x') or int(parts[3], 16) != 0:
            continue
        path = parts[4].strip()
        if not path.startswith('/'):
            path = path.partition(' ')[2].lstrip()
        if path.startswith('/') and os.path.realpath(path) == artifact:
            matches.append(int(parts[0], 16))
    return min(matches) if matches else None


def register_bits(frame, register, frame_register):
    if frame_register == 'x29' and register.startswith(('d', 's')):
        return int(frame.read_register('v' + register[1:])['d']['u'][0])
    return int(frame.read_register(register))


def read_register_home(frame, home, frame_register):
    return register_bits(frame, home['register'], frame_register) & ((1 << (home['bytes'] * 8)) - 1)


def read_result_window(frame, region, index, relative_pc, key, frame_register):
    home = region.get(key) if index == 0 else None
    if not home or relative_pc < home['ready']:
        return ''
    try:
        return hex(read_register_home(frame, home, frame_register))
    except (gdb.error, ValueError, OverflowError, KeyError):
        return ''


def read_return_value(frame, home, frame_register):
    bits = read_register_home(frame, home, frame_register)
    if home['register'] == 's0':
        # The ARM64 return path widens then narrows. A zero could have come
        # from flushing a subnormal, and NaN payloads can change in conversion.
        magnitude = bits & 0x7fffffff
        if magnitude == 0 or magnitude > 0x7f800000:
            return ''
    return hex(bits)


def stack_bits(inferior, address, width):
    return int.from_bytes(bytes(inferior.read_memory(address, width)), 'little')


def read_homes(frame, inferior, homes, frame_register, prologue_offset, entry_arguments):
    values = []
    try:
        fp = int(frame.read_register(frame_register))
        sp = int(frame.read_register('rsp' if frame_register == 'rbp' else 'sp'))
    except (gdb.error, ValueError):
        fp = 0
        sp = 0
    for home in homes:
        aggregate_width = home.get('snapshot_aggregate_bytes', 0)
        width = aggregate_width or home['snapshot_bytes']
        try:
            entry = home.get('argument_entry', {})
            if prologue_offset is None and entry.get('aggregate_bytes') and not entry_arguments:
                continue
            if prologue_offset is not None and not entry:
                continue
            if prologue_offset is not None and prologue_offset < entry['ready']:
                if entry.get('register') and (prologue_offset == 0 or entry.get('preserve_register')):
                    bits = register_bits(frame, entry['register'], frame_register)
                    if entry.get('next_register'):
                        high = register_bits(frame, entry['next_register'], frame_register)
                        bits = (bits & ((1 << 64) - 1)) | (high << 64)
                elif 'stack_offset' in entry and (prologue_offset == 0 or entry.get('frame_ready')):
                    stack = sp
                    if prologue_offset != 0 and prologue_offset >= entry['stack_adjusted']:
                        stack = fp if prologue_offset >= entry['frame_ready'] else sp
                        if stack:
                            stack += 8 if frame_register == 'rbp' else 16
                    if not stack:
                        continue
                    bits = stack_bits(inferior, stack + entry['stack_offset'],
                                      8 if entry.get('indirect') else width)
                else:
                    continue
                if entry.get('indirect'):
                    pointer = bits & ((1 << 64) - 1)
                    if not pointer:
                        continue
                    bits = stack_bits(inferior, pointer, width)
            elif 'object_offset' in home:
                if not fp:
                    continue
                alignment = home.get('object_alignment', 1)
                bits = (fp + home['object_offset'] + alignment - 1) & -alignment
                if not sp <= bits < fp:
                    continue
            elif home.get('register'):
                bits = register_bits(frame, home['register'], frame_register)
            elif fp and 'frame_offset' in home:
                address = fp + home['frame_offset']
                if address < sp or address + width > fp:
                    continue
                bits = stack_bits(inferior, address, width)
            else:
                continue
        except (gdb.error, ValueError, OverflowError, KeyError):
            continue
        bits &= (1 << (width * 8)) - 1
        encoded = f'0x{bits:0{width * 2}x}' if aggregate_width else hex(bits)
        values.append({'id': home['value'], 'bits': encoded})
    return values


# Leave space in the existing 16 MiB debugger-output limit for ordinary homes.
RETENTION_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_RETENTION_READ_BYTES = 32 * 1024 * 1024


def bank_bytes(slot):
    return (slot['bytes'] + 7) & -8


def publication_offset(slot):
    return slot['offset'] + bank_bytes(slot) * (2 if slot.get('aggregate') else 1)


def retention_fingerprint(cells):
    fingerprint = 2166136261
    for offset in range(0, len(cells), 8):
        word = int.from_bytes(cells[offset:offset + 8], 'little')
        fingerprint = ((fingerprint ^ word) * 16777619) & ((1 << 64) - 1)
    return fingerprint


def retained_size(value):
    # The row contains one ID, one hex string, and JSON punctuation.
    return len(value['bits']) + 48


def fit_retained(values, budget):
    fitted = []
    for value in values:
        cost = retained_size(value)
        if cost > budget:
            return fitted, True
        fitted.append(value)
        budget -= cost
    return fitted, False


def decode_retained(slots, cells, fp, low, budget):
    retained = []
    for slot in slots:
        marker = fp + publication_offset(slot) - low
        selected = int.from_bytes(cells[marker:marker + 8], 'little')
        aggregate = slot.get('aggregate', False)
        if selected != 1 and not (selected == 2 and aggregate):
            continue
        offset = fp + slot['offset'] - low + (selected - 1) * bank_bytes(slot)
        width = slot['bytes']
        payload = cells[offset:offset + width]
        bits = '0x' + payload[::-1].hex() if aggregate else hex(int.from_bytes(payload, 'little'))
        value = {'id': slot['value'], 'bits': bits}
        cost = retained_size(value)
        if cost > budget:
            return retained, True
        retained.append(value)
        budget -= cost
    return retained, False


def read_retained(frame, inferior, record, frame_register, address, budget,
                  sealed=False, restored_fp=False):
    slots = record.get('slots', [])
    if not slots or not record['start'] <= address < record['end']:
        return [], False, False
    try:
        amd64 = frame_register == 'rbp'
        sp = int(frame.read_register('rsp' if amd64 else 'sp'))
        caller_save_bytes = 8 if amd64 else 16
        fp = (sp - caller_save_bytes if restored_fp
              else int(frame.read_register(frame_register)))
        low = fp + slots[-1]['offset']
        high = fp + publication_offset(slots[0]) + 8
        retired = low < sp
        if not fp or high > fp or low <= 0 or high <= low:
            return [], False, False
        if retired and (not sealed or sp > fp + caller_save_bytes):
            return [], False, False
        if high - low > MAX_RETENTION_READ_BYTES:
            return [], True, False
        cells = bytes(inferior.read_memory(low, high - low))
        if retired:
            measured = int(frame.read_register('r11' if amd64 else 'x14')) & ((1 << 64) - 1)
            if retention_fingerprint(cells) != measured:
                return [], False, False
    except (gdb.error, ValueError, OverflowError):
        return [], False, False
    retained, truncated = decode_retained(slots, cells, fp, low, budget)
    return retained, truncated, retired


def read_returned_retention(frame, inferior, slots, frame_register, pc, budget):
    try:
        amd64 = frame_register == 'rbp'
        sp = int(frame.read_register('rsp' if amd64 else 'sp'))
        # Both backends leave the saved frame pointer and return PC in
        # the 16 bytes directly below SP at the caller's first boundary.
        fp = sp - 16
        low = fp + slots[-1]['offset']
        high = fp + publication_offset(slots[0]) + 8
        end_register = 'r10' if amd64 else 'x9'
        if low <= 0 or high <= low or int(frame.read_register(end_register)) != high:
            return [], False
        if (stack_bits(inferior, fp, 8) != int(frame.read_register(frame_register))
                or stack_bits(inferior, fp + 8, 8) != pc):
            return [], False
        if high - low > MAX_RETENTION_READ_BYTES:
            return [], True
        cells = bytes(inferior.read_memory(low, high - low))
        measured = int(frame.read_register('r11' if amd64 else 'x14')) & ((1 << 64) - 1)
        if retention_fingerprint(cells) != measured:
            return [], False
        return decode_retained(slots, cells, fp, low, budget)
    except (gdb.error, ValueError, OverflowError):
        return [], False


def read_indirect_target(frame, inferior, frame_register, slot, base, preferred_base):
    try:
        fp = int(frame.read_register(frame_register))
        sp = int(frame.read_register('rsp' if frame_register == 'rbp' else 'sp'))
        address = fp + slot
        if not fp or not sp or address < sp or address + 8 > fp:
            return ''
        target = stack_bits(inferior, address, 8)
        if target >= base:
            return hex(target - base + preferred_base)
    except (gdb.error, ValueError, OverflowError):
        pass
    return ''


def advance_retained_epilogue(plan, entry, target):
    thread = gdb.selected_thread()
    if thread is None:
        return None
    inferior = gdb.selected_inferior()
    try:
        frame = gdb.newest_frame()
        if frame is None or frame.pc() != entry:
            return None
        base = image_base(plan['artifact'])
        if base is None:
            return None
        address = entry - base + plan['preferred_base']
        region = next((r for r in plan['ranges'] if r['start'] <= address < r['end']), None)
        if not region or not region.get('ends_frame'):
            return None
        record = plan['retention'][region['function']]
        values, truncated, _ = read_retained(frame, inferior, record,
                                              plan['frame_register'], address, RETENTION_OUTPUT_BYTES)
        instructions = frame.architecture().disassemble(entry, target)
        pcs = [instruction['addr'] for instruction in instructions]
        if len(pcs) < 2 or len(pcs) > 32 or pcs[0] != entry or pcs[-1] != target:
            return None
        original_thread = thread.ptid
        interrupted = []
        def record_stop(event):
            if isinstance(event, (gdb.BreakpointEvent, gdb.SignalEvent)):
                interrupted.append(event)
        gdb.execute('set scheduler-locking step', to_string=True)
        gdb.events.stop.connect(record_stop)
        try:
            for expected in pcs[1:]:
                gdb.execute('stepi', to_string=True)
                stepped = gdb.selected_thread()
                if interrupted or stepped is None or stepped.ptid != original_thread:
                    return None
                frame = gdb.newest_frame()
                if frame is None or frame.pc() != expected:
                    return None
        finally:
            gdb.events.stop.disconnect(record_stop)
        gdb.write('VGUARD_STEPPED_STOP\n')
        return {'thread': original_thread, 'pc': target, 'values': values, 'truncated': truncated}
    except (gdb.error, ValueError, OverflowError, KeyError):
        return None


def collect(plan, epilogue_sample):
    selected = gdb.selected_thread()
    if selected is None:
        return []
    base = image_base(plan['artifact'])
    if base is None:
        return []
    inferior = gdb.selected_inferior()
    ranges = plan['ranges']
    starts = [region['start'] for region in ranges]
    writes = plan.get('writes', [])
    write_starts = [write['start'] for write in writes]
    returns = plan.get('returns', {})
    return_sites = returns.get('sites', {})
    return_entries = returns.get('entries', {})
    frames = []
    budget = RETENTION_OUTPUT_BYTES
    threads = inferior.threads() if plan['all_frames'] else [selected]
    if plan.get('retention') and plan['all_frames']:
        threads = [selected, *(thread for thread in threads if thread.ptid != selected.ptid)]
    try:
        for thread in threads:
            thread.switch()
            frame = gdb.newest_frame()
            index = 0
            while frame is not None and index < 128 and len(frames) < 256:
                pc = frame.pc()
                address = pc - base + plan['preferred_base'] - (1 if index else 0)
                offset = bisect.bisect_right(starts, address) - 1
                if offset >= 0 and ranges[offset]['start'] <= address < ranges[offset]['end']:
                    region = ranges[offset]
                    prologue = region.get('prologue', False)
                    if not prologue or index == 0:
                        homes = plan['homes'].get(region['function'], [])
                        relative_pc = address - region['start']
                        return_home = region.get('return_home') if index == 0 else None
                        return_offset = region.get('recovery_prefix', 0)
                        return_bits = ''
                        if return_home and relative_pc >= return_offset:
                            try:
                                return_bits = read_return_value(frame, return_home, plan['frame_register'])
                            except (gdb.error, ValueError, OverflowError, KeyError):
                                pass
                            if relative_pc > return_offset:
                                homes = []
                        record = plan.get('retention', {}).get(region['function'], {})
                        retired_fp = region.get('retired_fp', 0)
                        sealed = index == 0 and retired_fp > 0 and relative_pc >= return_offset
                        retained, truncated, after_teardown = [], False, False
                        if record and (sealed or not region.get('ends_frame')
                                       or relative_pc <= return_offset):
                            retained, truncated, after_teardown = read_retained(
                                frame, inferior, record, plan['frame_register'], address, budget,
                                sealed, sealed and relative_pc >= retired_fp)
                        if sealed and relative_pc > return_offset:
                            homes = []
                        before_teardown = (index == 0 and epilogue_sample is not None
                                           and pc == epilogue_sample['pc']
                                           and thread.ptid == epilogue_sample['thread'])
                        if before_teardown:
                            retained, truncated = fit_retained(epilogue_sample['values'], budget)
                            truncated = epilogue_sample['truncated'] or truncated
                        budget -= sum(retained_size(value) for value in retained)
                        returned, returned_truncated = [], False
                        returned_target = ''
                        if index == 0 and thread.ptid == selected.ptid:
                            site = return_sites.get(hex(address), {})
                            callee = site.get('function')
                            slot = site.get('target_slot')
                            if slot:
                                returned_target = read_indirect_target(
                                    frame, inferior, plan['frame_register'], slot, base,
                                    plan['preferred_base'])
                                callee = return_entries.get(returned_target)
                            if callee:
                                returned, returned_truncated = read_returned_retention(
                                    frame, inferior, plan['retention'][callee]['slots'],
                                    plan['frame_register'], pc, budget)
                                budget -= sum(retained_size(value) for value in returned)
                        pending = None
                        if index == 0 and writes:
                            write_index = bisect.bisect_right(write_starts, address) - 1
                            if write_index >= 0 and address < writes[write_index]['end']:
                                home = writes[write_index]['home']
                                readings = read_homes(frame, inferior, [home],
                                                      plan['frame_register'], None, False)
                                pending = readings[0] if readings else None
                        frames.append({
                            'thread': thread.num, 'selected': thread.num == selected.num,
                            'index': index, 'pc': hex(pc),
                            'at_entry': address == region['start'] and index == 0,
                            'return_bits': return_bits,
                            'retained': retained,
                            'pending': pending,
                            'retained_truncated': truncated,
                            'retained_before_teardown': before_teardown,
                            'retained_after_teardown': after_teardown,
                            'returned': returned,
                            'returned_target': returned_target,
                            'returned_truncated': returned_truncated,
                            'result_bits': read_result_window(frame, region, index, relative_pc,
                                                              'result_home', plan['frame_register']),
                            'transfer_bits': read_result_window(frame, region, index, relative_pc,
                                                                'transfer_home', plan['frame_register']),
                            'values': [] if region.get('retained_only') else read_homes(
                                                 frame, inferior, homes, plan['frame_register'],
                                                 relative_pc if prologue else None,
                                                 index == 0 and relative_pc == 0
                                                 and region.get('entry_arguments', False)),
                        })
                if not plan['all_frames'] and (not plan.get('unmapped_caller') or (index == 0 and frames)):
                    break
                frame = frame.older()
                index += 1
    finally:
        selected.switch()
    return frames


def write_recovery_snapshot(plan, epilogue_sample):
    frames = collect(plan, epilogue_sample)
    with open(vguard_recovery_output, 'w', encoding='utf-8') as destination:
        json.dump(frames, destination)


with open(vguard_recovery_plan, encoding='utf-8') as source:
    plan = json.load(source)
if 'vguard_epilogue' in globals():
    vguard_epilogue_sample = advance_retained_epilogue(plan, *vguard_epilogue)
else:
    write_recovery_snapshot(plan, None)
