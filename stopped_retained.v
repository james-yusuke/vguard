module main

struct NativeRetainedSlot {
	value     int
	bytes     int
	offset    int
	argument  bool @[omitempty]
	aggregate bool @[omitempty]
}

fn (slot NativeRetainedSlot) span() i64 {
	banks := if slot.aggregate { 2 } else { 1 }
	return ((((i64(slot.bytes) + 7) & ~i64(7)) * banks) + 8 + 15) & ~i64(15)
}

struct NativeRetention {
	function string
	symbol   string
	start    int
	end      int
	slots    []NativeRetainedSlot
}

struct RecoveryRetention {
	start u64
	end   u64
	slots []NativeRetainedSlot
}

fn (bundle &Bundle) recovery_retention() !map[string]RecoveryRetention {
	mut retention := map[string]RecoveryRetention{}
	if bundle.native_retention.len == 0 {
		return retention
	}
	if !bundle.manifest.options.retain_ssa || bundle.image.format != 'elf'
		|| bundle.manifest.options.backend !in ['amd64', 'arm64'] {
		return error('native retention requires a Linux build with --retain-ssa')
	}
	mut entries := map[string]u64{}
	for range in bundle.ranges {
		section := bundle.image.section(range.section)!
		entries[range.location.function] = section.address + range.function_start
	}
	mut intervals := []RecoveryRetention{cap: bundle.native_retention.len}
	for record in bundle.native_retention {
		symbol := bundle.image.symbols[record.symbol] or { return error('missing native retention symbol') }
		section := bundle.image.section(symbol.section)!
		if record.function == '' || record.function in retention || record.start <= 0
			|| record.end <= record.start || symbol.address < section.address
			|| symbol.address - section.address >= section.size
			|| u64(record.end) > section.size - (symbol.address - section.address)
			|| (symbol.size > 0 && u64(record.end) > symbol.size)
			|| (record.function in entries && entries[record.function] != symbol.address) {
			return error('invalid native retention range in ${record.function}')
		}
		if record.slots.len == 0 {
			return error('invalid native retention slot count')
		}
		mut ids := map[int]bool{}
		for i, slot in record.slots {
			if slot.value <= 0 || slot.value in ids || slot.bytes <= 0
				|| (!slot.aggregate && slot.bytes !in [1, 2, 4, 8])
				|| i64(slot.offset) + slot.span() > 0 || slot.offset % 16 != 0
				|| (i > 0 && i64(record.slots[i - 1].offset) - slot.offset != slot.span()) {
				return error('invalid native retention slot')
			}
			ids[slot.value] = true
		}
		interval := RecoveryRetention{
			start: symbol.address + u64(record.start)
			end:   symbol.address + u64(record.end)
			slots: record.slots
		}
		retention[record.function] = interval
		intervals << interval
	}
	intervals.sort(a.start < b.start)
	for i in 1 .. intervals.len {
		if intervals[i - 1].end > intervals[i].start {
			return error('overlapping native retention functions')
		}
	}
	return retention
}

// These ranges are used only by the debugger. They never enter resolve's source map.
fn retention_gaps(ranges []RecoveryRange, retention map[string]RecoveryRetention) []RecoveryRange {
	mut covered := map[string][]RecoveryRange{}
	for range in ranges {
		if range.function in retention {
			covered[range.function] << range
		}
	}
	mut result := []RecoveryRange{}
	for function, region in retention {
		mut start := region.start
		for range in covered[function] {
			if range.start >= region.end {
				break
			}
			if start < range.start {
				result << RecoveryRange{ start: start, end: range.start, function: function, retained_only: true }
			}
			if range.end > start {
				start = range.end
			}
		}
		if start < region.end {
			result << RecoveryRange{ start: start, end: region.end, function: function, retained_only: true }
		}
	}
	return result
}

fn read_retained_values(frame DebuggerValueFrame, slots []NativeRetainedSlot) []StoppedSsaValue {
	if frame.retained.len == 0 {
		return []
	}
	mut by_value := map[int]NativeRetainedSlot{}
	for slot in slots {
		by_value[slot.value] = slot
	}
	mut values := []StoppedSsaValue{cap: frame.retained.len}
	for reading in frame.retained {
		slot := by_value[reading.id] or { continue }
		bits := if slot.aggregate {
			if !reading.bits.starts_with('0x') || i64(reading.bits.len) != 2 + i64(slot.bytes) * 2
				|| reading.bits[2..].bytes().any(!it.is_hex_digit()) {
				continue
			}
			reading.bits
		} else {
			scalar := parse_address(reading.bits) or { continue }
			if slot.bytes < 8 && scalar >= (u64(1) << (slot.bytes * 8)) {
				continue
			}
			hex_address(scalar)
		}
		values << StoppedSsaValue{
			value:        slot.value
			bits:         bits
			bytes:        slot.bytes
			storage:      'frame_retention'
			frame_offset: slot.offset
			argument:     slot.argument
			evidence:     if frame.retained_before_teardown {
				'native_ssa_retained_before_teardown'
			} else if frame.retained_after_teardown {
				'native_ssa_retained_after_teardown'
			} else {
				'native_ssa_retained_definition'
			}
		}
	}
	values.sort(a.value < b.value)
	return values
}

struct RecoveryRetentionWrite {
	start u64
	end   u64
	home  NativeValueHome
}

fn (bundle &Bundle) recovery_retention_writes(retention map[string]RecoveryRetention, homes map[string][]NativeValueHome) ![]RecoveryRetentionWrite {
	mut writes := []RecoveryRetentionWrite{}
	mut homes_by_id := map[int]NativeValueHome{}
	mut slots := map[int]NativeRetainedSlot{}
	mut aggregate_homes := map[int]NativeValueHome{}
	for home in bundle.native_homes or { []NativeValueHome{} } {
		if home.frame_offset != none && home.register == '' && home.object_offset == none {
			aggregate_homes[home.value] = home
		}
	}
	for function, record in retention {
		for slot in record.slots {
			slots[slot.value] = slot
		}
		for home in homes[function] {
			if home.snapshot_bytes > 0 {
				homes_by_id[home.value] = home
			}
		}
	}
	for range in bundle.ranges {
		if range.retained_value == 0 {
			continue
		}
		function := range.location.function
		record := retention[function] or { return error('retention write is outside a retained function') }
		if range.retained_value !in slots {
			return error('retention write names an unknown retained value')
		}
		section := bundle.image.section(range.section)!
		start := section.address + range.end
		end := section.address + range.retained_end
		if start < record.start || end > record.end || end <= start {
			return error('invalid native retention write range')
		}
		slot := slots[range.retained_value]
		home := if slot.aggregate {
			native := aggregate_homes[slot.value] or { continue }
			offset := native.frame_offset or { continue }
			if offset > -slot.bytes {
				continue
			}
			NativeValueHome{ ...native, snapshot_aggregate_bytes: slot.bytes }
		} else {
			homes_by_id[slot.value] or { continue }
		}
		if home.function != function || (!slot.aggregate && home.snapshot_bytes != slot.bytes) {
			return error('retention write does not match the native value home')
		}
		writes << RecoveryRetentionWrite{ start: start, end: end, home: home }
	}
	writes.sort(a.start < b.start)
	for i in 1 .. writes.len {
		if writes[i - 1].end > writes[i].start {
			return error('overlapping native retention writes')
		}
	}
	return writes
}

fn pending_retained_definition(reading DebuggerValue, writes []RecoveryRetentionWrite, address u64) ?StoppedSsaValue {
	mut low := 0
	mut high := writes.len
	for low < high {
		mid := low + (high - low) / 2
		if writes[mid].end <= address {
			low = mid + 1
		} else {
			high = mid
		}
	}
	if low == writes.len || address < writes[low].start || writes[low].home.value != reading.id {
		return none
	}
	value := stopped_home_reading(writes[low].home, reading) or { return none }
	return StoppedSsaValue{ ...value, evidence: 'native_ssa_completed_definition' }
}
