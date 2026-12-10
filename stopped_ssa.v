module main

import json2
import os
import strings

const max_recovery_homes = 1024
const max_recovery_aggregate_homes = 8

struct RecoveryEdge {
	start  u64
	end    u64
	target int
}

struct RecoveryRange {
	start           u64
	end             u64
	function        string
	prologue        bool                @[omitempty]
	entry_arguments bool                @[omitempty]
	retained_only   bool                @[omitempty]
	ends_frame      bool                @[omitempty]
	retired_fp      int                 @[omitempty]
	recovery_prefix int                 @[omitempty]
	return_home     ?NativeReturnHome   @[omitempty]
	control_homes   ?NativeControlHomes @[omitempty]
	result_home     ?NativeResultHome   @[omitempty]
	transfer_home   ?NativeTransferHome @[omitempty]
	edges           []RecoveryEdge      @[skip]
	probe_location  ?Location           @[skip]
	probe_phase     string              @[omitempty]
}

struct RecoveryPlan {
	artifact        string
	preferred_base  u64
	frame_register  string
	all_frames      bool
	unmapped_caller bool @[omitempty]
	ranges          []RecoveryRange
	retention       map[string]RecoveryRetention @[omitempty]
	writes          []RecoveryRetentionWrite     @[omitempty]
	returns         RecoveryReturns
	homes           map[string][]NativeValueHome
	graph           ?SsaGraph @[skip]
}

struct DebuggerValue {
	id   int
	bits string
}

struct DebuggerValueFrame {
	thread                   int
	selected                 bool
	index                    int
	pc                       string
	at_entry                 bool
	values                   []DebuggerValue
	return_bits              string
	result_bits              string
	transfer_bits            string
	retained                 []DebuggerValue
	pending                  ?DebuggerValue
	retained_before_teardown bool
	retained_after_teardown  bool
	retained_truncated       bool
	returned                 []DebuggerValue
	returned_target          string
	returned_truncated       bool
}

struct StoppedSsaValue {
	value        int
	bits         string
	bytes        int
	storage      string
	register     string @[omitempty]
	frame_offset ?int   @[omitempty]
	argument     bool   @[omitempty]
	evidence     string @[omitempty]
	event        int    @[omitempty]
}

struct StoppedSsaSuccessor {
	location Location
	values   []StoppedSsaValue
}

struct StoppedSsa {
	evidence           string = 'debugger_at_stop'
	location           Location
	thread             int
	frame              int
	values             []StoppedSsaValue
	truncated          bool                 @[omitempty]
	native_successor   ?StoppedSsaSuccessor @[omitempty]
	retained_values    []StoppedSsaValue    @[omitempty]
	retained_truncated bool                 @[omitempty]
}

struct ReturnedSsa {
	evidence  string = 'native_ssa_retained_after_return'
	function  string
	thread    int
	values    []StoppedSsaValue
	indirect  bool @[omitempty]
	truncated bool @[omitempty]
}

fn stable_aggregate_widths(graph SsaGraph, loads map[int]PlacedRange, scalar_homes map[int]bool) map[int]int {
	mut widths := map[int]int{}
	mut functions_with_asm := map[string]bool{}
	for instr in graph.instructions {
		if instr.op == 'inline_asm' {
			functions_with_asm[instr.function] = true
		}
		if load := loads[instr.id] {
			if instr.op == 'load' && instr.function == load.location.function {
				widths[instr.id] = load.aggregate_bytes
			}
		}
	}
	// The copied bytes can outlive the load only while the private slot is
	// never exposed as an address or used as a writable aggregate base.
	for instr in graph.instructions {
		for i, operand in instr.operands {
			if operand.role !in ['use', 'definition'] || operand.id !in widths {
				continue
			}
			if i != 0 || operand.role != 'use' || instr.function in functions_with_asm
				|| (instr.op !in ['store', 'ret'] && !(instr.op == 'extractvalue'
					&& instr.id in scalar_homes)) {
				widths.delete(operand.id)
			}
		}
	}
	return widths
}

// Runtime probes have separate ranges. They identify the before/after state of
// an SSA instruction but do not give those machine bytes a source location.
fn (bundle &Bundle) probe_recovery_ranges() ![]RecoveryRange {
	if bundle.native_recovery.len == 0 {
		return []
	}
	if bundle.image.format != 'elf' || !bundle.manifest.options.trace_runtime {
		return error('native recovery windows require an ELF runtime trace')
	}
	mut by_entry := map[u64]PlacedRange{}
	for range in bundle.ranges {
		section := bundle.image.section(range.section)!
		// Source ranges are sorted by section and offset. Keep each function's
		// last range as an upper bound for its emitted runtime probes.
		by_entry[section.address + range.function_start] = range
	}
	mut ranges := []RecoveryRange{cap: bundle.native_recovery.len}
	for window in bundle.native_recovery {
		symbol := bundle.image.symbols[window.symbol] or {
			return error('native recovery window refers to a missing symbol')
		}
		owner := by_entry[symbol.address] or {
			return error('native recovery window is outside a mapped function')
		}
		if owner.section != symbol.section || owner.location.function != window.function
			|| window.start < 0 || window.end <= window.start
			|| u64(window.end) > owner.end - owner.function_start || window.value <= 0
			|| window.op == '' || window.phase !in ['before', 'after'] {
			return error('invalid native recovery window in ${window.function}')
		}
		ranges << RecoveryRange{
			start:          symbol.address + u64(window.start)
			end:            symbol.address + u64(window.end)
			function:       window.function
			probe_phase:    window.phase
			probe_location: Location{
				function:   window.function
				ssa_value:  window.value
				ssa_opcode: window.op
				precision:  if window.phase == 'before' {
					'native_probe_before_ssa'
				} else {
					'native_probe_after_ssa'
				}
			}
		}
	}
	return ranges
}

fn (bundle &Bundle) prologue_recovery_ranges() ![]RecoveryRange {
	if bundle.native_prologues.len == 0 {
		return []
	}
	if bundle.image.format != 'elf' || bundle.manifest.options.backend !in ['amd64', 'arm64'] {
		return error('native prologues require a supported ELF backend')
	}
	mut regions := []RecoveryRange{cap: bundle.native_prologues.len}
	for entry in bundle.native_prologues {
		symbol := bundle.image.symbols[entry.symbol] or {
			return error('native prologue refers to a missing symbol')
		}
		section := bundle.image.section(symbol.section)!
		if entry.function == '' || entry.end <= 0 || symbol.address < section.address
			|| symbol.address - section.address >= section.size
			|| u64(entry.end) > section.size - (symbol.address - section.address)
			|| (symbol.size > 0 && u64(entry.end) > symbol.size) {
			return error('invalid native prologue in ${entry.function}')
		}
		regions << RecoveryRange{
			start:    symbol.address
			end:      symbol.address + u64(entry.end)
			function: entry.function
			prologue: true
		}
	}
	return regions
}

fn aggregate_argument_width(home NativeValueHome, backend string, prologue_bytes u64) !int {
	entry := home.argument_entry or { return 0 }
	width := entry.aggregate_bytes
	if width == 0 {
		if entry.indirect || entry.next_register != '' {
			return error('invalid scalar native argument entry')
		}
		return 0
	}
	if prologue_bytes == 0 {
		return 0
	}
	frame_offset := home.frame_offset or { 0 }
	if width <= 8 || width > max_recovery_aggregate_bytes || !home.snapshot_argument
		|| home.snapshot_bytes != 0 || home.register != '' || frame_offset > -width
		|| home.object_offset != none || entry.ready <= 0 || u64(entry.ready) > prologue_bytes {
		return error('invalid aggregate native argument home')
	}
	registers := if backend == 'amd64' {
		['rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9']
	} else {
		['x0', 'x1', 'x2', 'x3', 'x4', 'x5', 'x6', 'x7']
	}
	if (entry.register == '') == (entry.stack_offset == none)
		|| entry.indirect != (backend == 'amd64' || width > 16) {
		return error('invalid aggregate native argument ABI')
	}
	if entry.register != '' {
		index := registers.index(entry.register)
		if index < 0 {
			return error('invalid aggregate native argument register')
		}
		if !entry.indirect {
			if index + 1 == registers.len || entry.next_register != registers[index + 1] {
				return error('invalid aggregate native argument register pair')
			}
			return width
		}
	} else {
		offset := entry.stack_offset or { return error('missing aggregate native argument stack offset') }
		if offset < 0 || offset % 8 != 0 || entry.stack_adjusted <= 0
			|| entry.frame_ready <= entry.stack_adjusted || entry.frame_ready >= entry.ready {
			return error('invalid aggregate native argument stack offset')
		}
	}
	if entry.next_register != '' {
		return error('unexpected aggregate native argument register pair')
	}
	return width
}

fn (bundle &Bundle) edge_recovery_windows() !map[int][]RecoveryEdge {
	mut windows := map[int][]RecoveryEdge{}
	if bundle.native_edges.len == 0 {
		return windows
	}
	if bundle.image.format != 'elf' || bundle.manifest.options.backend !in ['amd64', 'arm64'] {
		return error('native edges require a supported ELF backend')
	}
	mut terminators := map[int]PlacedRange{}
	for range in bundle.ranges {
		if range.location.ssa_opcode in ['br', 'jmp'] {
			terminators[range.location.ssa_value] = range
		}
	}
	for edge in bundle.native_edges {
		owner := terminators[edge.value] or { return error('native edge has no SSA terminator') }
		section := bundle.image.section(owner.section)!
		symbol := bundle.image.symbols[edge.symbol] or { return error('missing native edge symbol') }
		if owner.location.function != edge.function || owner.section != symbol.section
			|| section.address + owner.function_start != symbol.address || edge.target < 0
			|| edge.start < 0 || edge.end <= edge.start
			|| u64(edge.start) < owner.start - owner.function_start
			|| u64(edge.end) > owner.end - owner.function_start {
			return error('invalid native edge in ${edge.function}')
		}
		start := u64(edge.start) - (owner.start - owner.function_start)
		end := start + u64(edge.end - edge.start)
		if windows[edge.value].any(start < it.end && it.start < end) {
			return error('overlapping native edges in ${edge.function}')
		}
		windows[edge.value] << RecoveryEdge{ start: start, end: end, target: edge.target }
	}
	return windows
}

fn (bundle &Bundle) recovery_plan(all_frames bool) !RecoveryPlan {
	native_homes := bundle.native_homes or { return error('build with --trace-ssa to recover stopped values') }
	frame_register := if bundle.manifest.options.backend == 'amd64' { 'rbp' } else { 'x29' }
	mut valid_registers := native_debug_registers(bundle.manifest.options.backend)
	if frame_register == 'x29' {
		for number in 8 .. 16 {
			valid_registers << 'd${number}'
		}
	}
	prologues := bundle.prologue_recovery_ranges()!
	edges := bundle.edge_recovery_windows()!
	mut prologues_by_function := map[string]RecoveryRange{}
	for prologue in prologues {
		if prologue.function in prologues_by_function {
			return error('duplicate native prologue in ${prologue.function}')
		}
		prologues_by_function[prologue.function] = prologue
	}
	mut homes := map[string][]NativeValueHome{}
	mut loads := map[int]PlacedRange{}
	for range in bundle.ranges {
		if range.aggregate_bytes > 0 {
			loads[range.location.ssa_value] = range
		}
	}
	graph := if loads.len > 0 { ?SsaGraph(bundle.read_ssa_graph()!) } else { none }
	mut aggregate_widths := map[int]int{}
	if recorded := graph {
		mut scalar_homes := map[int]bool{}
		for home in native_homes {
			if home.snapshot_bytes in [1, 2, 4, 8] {
				scalar_homes[home.value] = true
			}
		}
		aggregate_widths = stable_aggregate_widths(recorded, loads, scalar_homes)
	}
	mut aggregate_counts := map[string]int{}
	mut argument_counts := map[string]int{}
	for home in native_homes {
		width := aggregate_widths[home.value]
		frame_offset := home.frame_offset or { 0 }
		aggregate := width > 0 && home.snapshot_bytes == 0 && home.register == ''
			&& home.frame_offset != none && frame_offset <= -width && home.object_offset == none
			&& loads[home.value].location.function == home.function
			&& aggregate_counts[home.function] < max_recovery_aggregate_homes
		prologue := prologues_by_function[home.function]
		argument_width := aggregate_argument_width(home, bundle.manifest.options.backend,
			prologue.end - prologue.start)!
		aggregate_argument := argument_width > 0
			&& argument_counts[home.function] < max_recovery_aggregate_homes
		if !aggregate_argument && !aggregate && (home.snapshot_bytes !in [1, 2, 4, 8]
			|| (home.register != '' && home.register !in valid_registers)) {
			continue
		}
		if alignment := home.object_alignment {
			if alignment <= 0 || (alignment & (alignment - 1)) != 0 {
				return error('invalid alignment in native value home')
			}
		}
		if homes[home.function].len < max_recovery_homes {
			homes[home.function] << NativeValueHome{
				...home
				snapshot_aggregate_bytes: if aggregate_argument {
					argument_width
				} else if aggregate {
					width
				} else {
					0
				}
			}
			if aggregate {
				aggregate_counts[home.function]++
			}
			if aggregate_argument {
				argument_counts[home.function]++
			}
		}
	}
	if homes.len == 0 && prologues.len == 0 && !bundle.ranges.any(it.return_home != none || it.result_home != none
		|| it.transfer_home != none) {
		return error('rebuild with the compiler patch that records recoverable native value homes')
	}
	mut ranges := bundle.probe_recovery_ranges()!
	mut first_probe := map[string]u64{}
	for probe in ranges {
		if probe.function !in first_probe || probe.start < first_probe[probe.function] {
			first_probe[probe.function] = probe.start
		}
	}
	ranges << prologues
	mut seen := map[string]bool{}
	for range in bundle.ranges {
		function := range.location.function
		if returned := range.return_home {
			expected := if frame_register == 'rbp' { ['rax'] } else { ['x0', 's0', 'd0'] }
			if returned.register !in expected {
				return error('return home uses a register from a different native backend')
			}
		}
		if result_home := range.result_home {
			expected := if frame_register == 'rbp' { 'rax' } else { 'x8' }
			if result_home.register != expected {
				return error('result home uses a register from a different native backend')
			}
		}
		if transfer := range.transfer_home {
			expected := if frame_register == 'rbp' {
				'rax'
			} else if range.location.ssa_opcode == 'assign' {
				'x8'
			} else {
				'x0'
			}
			if transfer.register != expected {
				return error('transfer home uses a register incompatible with the native backend or opcode')
			}
		}
		section := bundle.image.section(range.section)!
		exact_entry := prologues_by_function[function] or { RecoveryRange{} }
		if exact_entry.prologue && exact_entry.start != section.address + range.function_start {
			return error('native prologue symbol does not match the mapped function ${function}')
		}
		if parameters := homes[function] {
			if function !in seen && !exact_entry.prologue {
				seen[function] = true
				function_start := section.address + range.function_start
				mut prologue_end := section.address + range.start
				if probe := first_probe[function] {
					if probe < prologue_end {
						prologue_end = probe
					}
				}
				if function_start < prologue_end && parameters.any(it.argument_entry != none) {
					ranges << RecoveryRange{
						start:    function_start
						end:      prologue_end
						function: function
						prologue: true
					}
				}
			}
		}
		ranges << RecoveryRange{
			start:           section.address + range.start
			end:             section.address + range.end
			function:        function
			entry_arguments: exact_entry.prologue && section.address + range.start == exact_entry.end
			ends_frame:      range.location.ssa_opcode == 'ret'
			retired_fp:      range.retired_fp
			recovery_prefix: range.recovery_prefix
			return_home:     range.return_home
			control_homes:   range.control_homes
			result_home:     range.result_home
			transfer_home:   range.transfer_home
			edges:           edges[range.location.ssa_value]
		}
	}
	ranges.sort(a.start < b.start)
	retention := bundle.recovery_retention()!
	for region in ranges {
		if region.retired_fp == 0 {
			continue
		}
		record := retention[region.function] or { return error('restore point has no retained frame') }
		if region.start + u64(region.recovery_prefix) < record.start || region.end > record.end
			|| (frame_register == 'x29' && (region.retired_fp % 4 != 0 || region.recovery_prefix % 4 != 0)) {
			return error('restore point is outside a retained frame')
		}
	}
	writes := bundle.recovery_retention_writes(retention, homes)!
	returns := bundle.recovery_returns(retention)!
	if retention.len > 0 {
		ranges << retention_gaps(ranges, retention)
		ranges.sort(a.start < b.start)
	}
	for i in 1 .. ranges.len {
		if ranges[i - 1].end > ranges[i].start {
			return error('overlapping native SSA recovery windows')
		}
	}
	return RecoveryPlan{
		artifact:       os.real_path(bundle.artifact)
		preferred_base: bundle.image.preferred_base
		frame_register: frame_register
		all_frames:     all_frames
		ranges:         ranges
		retention:      retention
		writes:         writes
		returns:        returns
		homes:          homes
		graph:          graph
	}
}

fn (plan &RecoveryPlan) region_at(address u64) ?RecoveryRange {
	mut lo := 0
	mut hi := plan.ranges.len
	for lo < hi {
		mid := (lo + hi) / 2
		if plan.ranges[mid].end <= address {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo < plan.ranges.len && plan.ranges[lo].start <= address {
		return plan.ranges[lo]
	}
	return none
}

// A sized ELF function gives GDB a disassembly boundary independent of the
// source map. Ambiguous overlapping symbols cannot establish that boundary.
fn (img &Image) unmapped_function_anchor(address u64) ?u64 {
	mut anchor := ?u64(none)
	for symbol in img.symbols.values() {
		if symbol.size == 0 || address < symbol.address || address - symbol.address >= symbol.size {
			continue
		}
		section := img.section(symbol.section) or { continue }
		if symbol.address < section.address || symbol.address - section.address >= section.size
			|| symbol.size > section.size - (symbol.address - section.address) {
			continue
		}
		if found := anchor {
			if found != symbol.address {
				return none
			}
		}
		anchor = symbol.address
	}
	return anchor
}

fn recover_prologue(frame DebuggerValueFrame, region RecoveryRange, offset u64, homes []NativeValueHome) StoppedSsa {
	mut parameters := map[int]NativeValueHome{}
	for home in homes {
		if home.snapshot_argument && home.argument_entry != none {
			parameters[home.value] = home
		}
	}
	mut values := []StoppedSsaValue{}
	for reading in frame.values {
		home := parameters[reading.id] or { continue }
		entry := home.argument_entry or { continue }
		value := stopped_home_reading(home, reading) or { continue }
		if entry.ready > 0 && offset >= u64(entry.ready) {
			values << value
		} else if entry.register != '' && (offset == 0 || entry.preserve_register) {
			values << StoppedSsaValue{
				...value
				storage:      if entry.indirect {
					'incoming_indirect_register'
				} else if entry.next_register != '' {
					'incoming_register_pair'
				} else {
					'incoming_register'
				}
				register:     entry.register
				frame_offset: none
			}
		} else if entry.stack_offset != none && (offset == 0 || entry.frame_ready > 0) {
			values << StoppedSsaValue{
				...value
				storage:      if entry.indirect {
					'incoming_indirect_stack'
				} else {
					'incoming_stack'
				}
				frame_offset: none
			}
		}
	}
	values.sort(a.value < b.value)
	return StoppedSsa{
		location:  Location{ function: region.function, precision: 'function_prologue' }
		thread:    frame.thread
		frame:     frame.index
		values:    values
		truncated: homes.len >= max_recovery_homes
	}
}

fn stopped_home_value(home NativeValueHome, bits u64) StoppedSsaValue {
	return StoppedSsaValue{
		value:        home.value
		bits:         hex_address(bits)
		bytes:        home.snapshot_bytes
		storage:      if home.object_offset != none {
			'frame_object_address'
		} else if home.register != '' {
			'register'
		} else {
			'frame_slot'
		}
		register:     home.register
		frame_offset: if home.object_offset != none {
			home.object_offset
		} else {
			home.frame_offset
		}
		argument:     home.snapshot_argument
	}
}

fn stopped_home_reading(home NativeValueHome, reading DebuggerValue) ?StoppedSsaValue {
	width := home.snapshot_aggregate_bytes
	if width > 0 {
		if !reading.bits.starts_with('0x') || reading.bits.len != 2 + width * 2
			|| reading.bits[2..].bytes().any(!it.is_hex_digit()) {
			return none
		}
		return StoppedSsaValue{
			value:        home.value
			bits:         reading.bits
			bytes:        width
			storage:      'frame_aggregate'
			frame_offset: home.frame_offset
			argument:     home.snapshot_argument
		}
	}
	bits := parse_address(reading.bits) or { return none }
	return stopped_home_value(home, bits)
}

fn prepare_gdb_recovery(plan RecoveryPlan, work string) ![]string {
	script := os.join_path(work, 'stopped-ssa.py')
	input := os.join_path(work, 'recovery-plan.json')
	output := os.join_path(work, 'stopped-ssa.json')
	os.write_file(script, $embed_file('compiler/stopped_ssa_gdb.py').to_string())!
	os.write_file(input, json2.encode(plan))!
	return ['-ex', 'python vguard_recovery_plan = ${json2.encode(input)}', '-ex',
		'python vguard_recovery_output = ${json2.encode(output)}', '-ex',
		'python exec(compile(open(${json2.encode(script)}, "rb").read(), ${json2.encode(script)}, "exec"))']
}

fn transfer_live_values(mut live map[int]bool, instruction SsaInstruction, homes map[int]NativeValueHome) {
	live.delete(instruction.id)
	for operand in instruction.operands {
		if operand.role == 'definition' {
			live.delete(operand.id)
		}
	}
	if instruction.op != 'phi' {
		for operand in instruction.operands {
			if operand.role == 'use' && operand.id in homes {
				live[operand.id] = true
			}
		}
	}
}

@[params]
struct StopLiveness {
	after bool
}

fn recover_live_values(graph SsaGraph, location Location, homes map[int]NativeValueHome, point StopLiveness) !map[int]bool {
	mut instructions := map[int]SsaInstruction{}
	mut blocks := map[int]SsaBlock{}
	mut predecessors := map[int][]int{}
	mut phi_inputs := map[int]map[int][]int{}
	for instruction in graph.instructions {
		if instruction.function == location.function {
			instructions[instruction.id] = instruction
			if instruction.op == 'phi' {
				for index in 0 .. instruction.operands.len / 2 {
					value := instruction.operands[2 * index]
					predecessor := instruction.operands[2 * index + 1]
					if value.id in homes && value.role == 'use' && predecessor.role == 'block' {
						mut incoming := phi_inputs[instruction.block]
						incoming[predecessor.id] << value.id
						phi_inputs[instruction.block] = incoming
					}
				}
			}
		}
	}
	root := instructions[location.ssa_value] or { return error('stop instruction is absent from the SSA graph') }
	if root.op != location.ssa_opcode {
		return error('stop instruction does not match the SSA graph')
	}
	mut pending := []int{}
	mut queued := map[int]bool{}
	for block in graph.blocks {
		if block.function == location.function {
			blocks[block.id] = block
			for successor in block.successors {
				predecessors[successor] << block.id
			}
			pending << block.id
			queued[block.id] = true
		}
	}
	mut live_in := map[int]map[int]bool{}
	mut live_out := map[int]map[int]bool{}
	for pending.len > 0 {
		id := pending.pop()
		queued.delete(id)
		block := blocks[id]
		mut live := map[int]bool{}
		for successor in block.successors {
			for value, _ in live_in[successor] {
				live[value] = true
			}
			for value in phi_inputs[successor][id] {
				live[value] = true
			}
		}
		live_out[id] = live.clone()
		for index := block.instructions.len - 1; index >= 0; index-- {
			instruction := instructions[block.instructions[index]] or { return error('missing instruction in SSA block') }
			transfer_live_values(mut live, instruction, homes)
		}
		// Backward transfer is monotonic, so equal cardinality means equal sets.
		if live.len != live_in[id].len {
			live_in[id] = live.move()
			for predecessor in predecessors[id] {
				if predecessor !in queued {
					pending << predecessor
					queued[predecessor] = true
				}
			}
		}
	}
	block := blocks[root.block] or { return error('missing stop block') }
	mut live := live_out[root.block].clone()
	for index := block.instructions.len - 1; index >= 0; index-- {
		id := block.instructions[index]
		if id == root.id && point.after {
			return live
		}
		transfer_live_values(mut live, instructions[id], homes)
		if id == root.id {
			return live
		}
	}
	return error('stop instruction is absent from its SSA block')
}

fn stopped_return_value(frame DebuggerValueFrame, location Location, graph SsaGraph, home NativeReturnHome) !StoppedSsaValue {
	if location.ssa_opcode != 'ret' {
		return error('the return home is not mapped to a return instruction')
	}
	for instruction in graph.instructions {
		if instruction.id != location.ssa_value || instruction.function != location.function {
			continue
		}
		if instruction.op != 'ret' || instruction.operands.len != 1
			|| instruction.operands[0].role != 'use' || instruction.operands[0].id != home.value {
			break
		}
		bits := parse_address(frame.return_bits) or { return error('GDB could not read the native return register') }
		if home.bytes < 8 && bits >> (home.bytes * 8) != 0 {
			return error('the sampled return value exceeds its SSA width')
		}
		return StoppedSsaValue{
			value:    home.value
			bits:     hex_address(bits)
			bytes:    home.bytes
			storage:  'return_register'
			register: home.register
			argument: instruction.operands[0].kind == 'argument'
		}
	}
	return error('the recorded native return home disagrees with the final SSA graph')
}

fn (control NativeControlHomes) includes(offset u64) bool {
	return offset <= u64(control.prefix_through) || (control.alternate_start > 0
		&& offset >= u64(control.alternate_start) && offset <= u64(control.alternate_through))
}

fn stopped_register_result(frame_index int, value int, home NativeResultHome, reading string, region RecoveryRange, offset u64) ?StoppedSsaValue {
	if frame_index != 0 || offset < u64(home.ready) || offset >= region.end - region.start
		|| reading == '' {
		return none
	}
	bits := parse_address(reading) or { return none }
	if home.bytes < 8 && bits >> (home.bytes * 8) != 0 {
		return none
	}
	return StoppedSsaValue{
		value:    value
		bits:     hex_address(bits)
		bytes:    home.bytes
		storage:  'result_register'
		register: home.register
	}
}

fn stopped_result_value(frame DebuggerValueFrame, location Location, region RecoveryRange, offset u64) ?StoppedSsaValue {
	home := region.result_home or { return none }
	return stopped_register_result(frame.index, location.ssa_value, home, frame.result_bits, region,
		offset)
}

fn stopped_transfer_value(frame DebuggerValueFrame, instruction SsaInstruction, region RecoveryRange, offset u64) ?StoppedSsaValue {
	transfer := region.transfer_home or { return none }
	if instruction.op == 'assign' {
		if instruction.operands.len != 2 || instruction.operands[0].role != 'definition'
			|| instruction.operands[0].id != transfer.value {
			return none
		}
	} else if instruction.op !in ['call', 'call_indirect'] || instruction.id != transfer.value {
		return none
	}
	home := NativeResultHome{ ready: transfer.ready, bytes: transfer.bytes, register: transfer.register }
	return stopped_register_result(frame.index, transfer.value, home, frame.transfer_bits, region,
		offset)
}

fn stopped_instruction(graph SsaGraph, location Location) !SsaInstruction {
	for instruction in graph.instructions {
		if instruction.id == location.ssa_value && instruction.function == location.function
			&& instruction.op == location.ssa_opcode {
			return instruction
		}
	}
	return error('stop instruction does not match the final SSA graph')
}

fn stopped_literal(operand SsaOperand) ?StoppedSsaValue {
	if operand.role != 'use' || operand.kind != 'constant' || operand.literal_bytes !in [
		1,
		2,
		4,
		8,
	] {
		return none
	}
	mut text := operand.text.replace('_', '')
	negative := text.starts_with('-')
	if negative {
		text = text[1..]
	}
	base := if text.starts_with('0x') || text.starts_with('0X') {
		16
	} else if text.starts_with('0b') || text.starts_with('0B') {
		2
	} else if text.starts_with('0o') || text.starts_with('0O') {
		8
	} else {
		10
	}
	digits := if base == 10 { text } else { text[2..] }
	if digits == '' || digits[0] in [`+`, `-`] {
		return none
	}
	magnitude := digits.parse_uint(base, 64) or { return none }
	word := if negative { u64(0) - magnitude } else { magnitude }
	return StoppedSsaValue{
		value:    operand.id
		bits:     hex_address(word & (u64(-1) >> (64 - operand.literal_bytes * 8)))
		bytes:    operand.literal_bytes
		storage:  'literal'
		evidence: 'compiler_ssa_literal'
	}
}

struct IntegerRecovery {
	definitions map[int]SsaInstruction
	homes       map[int]NativeValueHome
	parameters  map[int]StoppedSsaValue
mut:
	cache  map[int]u64
	budget int = 64
}

fn (mut state IntegerRecovery) evaluate(operand SsaOperand, bytes int) ?u64 {
	if state.budget <= 0 || operand.role != 'use' {
		return none
	}
	state.budget--
	if operand.kind == 'argument' {
		argument := state.parameters[operand.id] or { return none }
		if argument.bytes != bytes {
			return none
		}
		return parse_address(argument.bits) or { return none }
	}
	if literal := stopped_literal(operand) {
		if literal.bytes != bytes {
			return none
		}
		return parse_address(literal.bits) or { return none }
	}
	if operand.kind != 'instruction' {
		return none
	}
	home := state.homes[operand.id] or { return none }
	if home.snapshot_bytes != bytes || bytes !in [1, 2, 4, 8] {
		return none
	}
	if bits := state.cache[operand.id] {
		return bits
	}
	instruction := state.definitions[operand.id] or { return none }
	if instruction.operands.len != 2
		|| instruction.op !in ['and_', 'or_', 'xor'] {
		return none
	}
	left := state.evaluate(instruction.operands[0], bytes)?
	right := state.evaluate(instruction.operands[1], bytes)?
	word := match instruction.op {
		'and_' { left & right }
		'or_' { left | right }
		else { left ^ right }
	}
	bits := word & (u64(-1) >> (64 - bytes * 8))
	state.cache[operand.id] = bits
	return bits
}

fn rematerialized_stop_inputs(graph SsaGraph, instruction SsaInstruction, homes map[int]NativeValueHome, readings []StoppedSsaValue) []StoppedSsaValue {
	if instruction.op == 'phi' {
		return []
	}
	mut measured := map[int]bool{}
	mut parameters := map[int]StoppedSsaValue{}
	for reading in readings {
		measured[reading.value] = true
		if reading.argument && reading.storage == 'frame_slot' {
			parameters[reading.value] = reading
		}
	}
	if !instruction.operands.any(it.role == 'use' && it.kind == 'instruction'
		&& it.id in homes && it.id !in measured) {
		return []
	}
	// Both native backends emit these bitwise operations on the raw value bits.
	mut definitions := map[int]SsaInstruction{}
	for definition in graph.instructions {
		if definition.function == instruction.function {
			definitions[definition.id] = definition
		}
	}
	mut result := []StoppedSsaValue{}
	mut derivation := IntegerRecovery{ definitions: definitions, homes: homes, parameters: parameters }
	for operand in instruction.operands {
		if operand.kind != 'instruction' || operand.id in measured {
			continue
		}
		bytes := homes[operand.id].snapshot_bytes
		bits := derivation.evaluate(operand, bytes) or { continue }
		measured[operand.id] = true
		result << StoppedSsaValue{
			value:    operand.id
			bits:     hex_address(bits)
			bytes:    bytes
			storage:  'rematerialized'
			evidence: 'derived_ssa_integer'
		}
	}
	return result
}

fn register_preserved_by_probe(register string, backend string) bool {
	if register == '' {
		return true
	}
	if backend == 'amd64' {
		return register in ['rbx', 'r12', 'r13', 'r14', 'r15']
	}
	return register in ['x19', 'x20', 'x21', 'x22', 'x23', 'x24', 'x25', 'x26', 'x27', 'x28', 'd8',
		'd9', 'd10', 'd11', 'd12', 'd13', 'd14', 'd15']
}

fn edge_recovery_location(graph SsaGraph, terminator SsaInstruction, target int) !Location {
	mut destination := []int{}
	mut found := false
	for block in graph.blocks {
		if block.function != terminator.function {
			continue
		}
		if block.id == terminator.block && target in block.successors {
			found = true
		}
		if block.id == target {
			destination = block.instructions
		}
	}
	if !found || destination.len == 0 {
		return error('native edge does not match the SSA CFG')
	}
	mut instructions := map[int]SsaInstruction{}
	for instruction in graph.instructions {
		if instruction.block == target && instruction.function == terminator.function {
			instructions[instruction.id] = instruction
		}
	}
	for id in destination {
		instruction := instructions[id] or { return error('missing instruction in native successor') }
		if instruction.op != 'phi' {
			return Location{
				function:   terminator.function
				ssa_value:  instruction.id
				ssa_opcode: instruction.op
				precision:  'native_edge_before_successor'
			}
		}
	}
	return error('no SSA instruction after the successor phi definitions')
}

fn (bundle &Bundle) recover_frame(frame DebuggerValueFrame, base u64, graph SsaGraph, observations []NativeValueHome, region RecoveryRange, offset u64, unwound_fallback bool) !StoppedSsa {
	location := region.probe_location or {
		bundle.map_debugger_frame(parse_address(frame.pc)!, base, frame.index > 0)!
	}
	if frame.index == 0 {
		for edge in region.edges {
			if offset < edge.start || offset >= edge.end {
				continue
			}
			terminator := stopped_instruction(graph, location)!
			successor := edge_recovery_location(graph, terminator, edge.target)!
			return bundle.recover_edge_frame(frame, graph, observations, region, offset, location,
				successor)
		}
	}
	return bundle.recover_position(frame, graph, observations, region, offset, location,
		unwound_fallback, false)
}

fn (bundle &Bundle) recover_edge_frame(frame DebuggerValueFrame, graph SsaGraph, observations []NativeValueHome, region RecoveryRange, offset u64, location Location, successor Location) !StoppedSsa {
	edge := bundle.recover_position(frame, graph, observations, region, offset, successor, false,
		true)!
	incoming := bundle.recover_position(frame, graph, observations, region, offset, location, false,
		false) or { return edge }
	if incoming.values.len == 0 {
		return edge
	}
	if edge.values.len == 0 {
		return incoming
	}
	return StoppedSsa{
		...incoming
		native_successor: StoppedSsaSuccessor{ location: edge.location, values: edge.values }
	}
}

fn (bundle &Bundle) recover_position(frame DebuggerValueFrame, graph SsaGraph, observations []NativeValueHome, region RecoveryRange, offset u64, location Location, unwound_fallback bool, at_edge bool) !StoppedSsa {
	in_probe := region.probe_phase != ''
	instruction := stopped_instruction(graph, location)!
	mut literals := []StoppedSsaValue{}
	// A phi's operands are edge-specific and cannot be selected without a path.
	if !in_probe && !at_edge && instruction.op != 'phi' {
		for operand in instruction.operands {
			if literal := stopped_literal(operand) {
				if !literals.any(it.value == literal.value) {
					literals << literal
				}
			}
		}
	}
	mut returned := ?StoppedSsaValue(none)
	if home := region.return_home {
		if frame.index == 0 && offset >= u64(region.recovery_prefix) && frame.return_bits != '' {
			returned = stopped_return_value(frame, location, graph, home)!
		}
	}
	return_prefix := region.recovery_prefix > 0 && offset <= u64(region.recovery_prefix)
	control_homes := if control := region.control_homes { control.includes(offset) } else { false }
	if !in_probe && !at_edge && !frame.at_entry && !return_prefix && !control_homes && location.ssa_opcode in [
		'ret',
		'br',
		'jmp',
		'switch_',
		'inline_asm',
	] {
		if value := returned {
			literals = literals.filter(it.value != value.value)
			literals << value
		}
		if literals.len > 0 {
			literals.sort(a.value < b.value)
			return StoppedSsa{
				location: location
				thread:   frame.thread
				frame:    frame.index
				values:   literals
			}
		}
		return error('the stop is inside an instruction that can move SSA homes or the frame pointer')
	}
	mut homes := map[int]NativeValueHome{}
	native_homes := bundle.native_homes or { return error('the native value homes are missing') }
	for home in native_homes {
		if home.function == location.function {
			homes[home.value] = home
		}
	}
	mut observed_homes := map[int]NativeValueHome{}
	for home in observations {
		observed_homes[home.value] = home
	}
	live := recover_live_values(graph, location, homes, after: region.probe_phase == 'after')!
	mut occupied := map[string]int{}
	for id in live.keys() {
		register := homes[id].register
		if register != '' {
			occupied[register]++
		}
	}
	mut written := map[string]bool{}
	if !in_probe && !at_edge && !frame.at_entry {
		written[homes[location.ssa_value].register] = true
		for operand in instruction.operands {
			if operand.role == 'definition' {
				written[homes[operand.id].register] = true
			}
		}
	}
	mut values := []StoppedSsaValue{}
	for reading in frame.values {
		home := observed_homes[reading.id] or { continue }
		if (in_probe || unwound_fallback)
			&& !register_preserved_by_probe(home.register, bundle.manifest.options.backend) {
			continue
		}
		if reading.id !in live && !(home.snapshot_argument && home.register == '') {
			continue
		}
		if home.register != '' && (home.register in written || occupied[home.register] != 1) {
			continue
		}
		if value := stopped_home_reading(home, reading) {
			values << value
		}
	}
	if value := returned {
		if !values.any(it.value == value.value) {
			values << value
		}
	}
	for literal in literals {
		if !values.any(it.value == literal.value) {
			values << literal
		}
	}
	if !in_probe && !at_edge {
		values << rematerialized_stop_inputs(graph, instruction, homes, values)
	}
	if result := stopped_result_value(frame, location, region, offset) {
		values << result
	}
	if transfer := stopped_transfer_value(frame, instruction, region, offset) {
		values = values.filter(it.value != transfer.value)
		values << transfer
	}
	values.sort(a.value < b.value)
	return StoppedSsa{
		location:  location
		thread:    frame.thread
		frame:     frame.index
		values:    values
		truncated: homes.len >= max_recovery_homes
	}
}

fn (bundle &Bundle) with_stopped_ssa(report Diagnosis, stop NativeStop, work string, debugger_error string, plan RecoveryPlan) !Diagnosis {
	base := stop.load_base or { return error('debugger did not identify the artifact load address') }
	data := read_output(os.join_path(work, 'stopped-ssa.json'))!
	if data == '' {
		message := debugger_error.trim_space()
		return error(if message == '' {
			'GDB with Python support could not capture any frame data'
		} else {
			'GDB could not capture frame data (${message})'
		})
	}
	frames := json2.decode[[]DebuggerValueFrame](data)!
	graph := plan.graph or { bundle.read_ssa_graph()! }
	mut result := []StoppedSsa{}
	mut selected := ?StoppedSsa(none)
	mut returned := ?ReturnedSsa(none)
	mut has_mapped_top := false
	mut location := report.location
	mut location_error := report.location_error
	mut runtime_stop := report.runtime_stop
	mut reason := 'the stopped thread has no frame with recoverable native SSA values'
	for frame in frames {
		pc := parse_address(frame.pc) or { continue }
		frame_pc := if frame.index > 0 && pc > base { pc - 1 } else { pc }
		address := bundle.address_from_load_base(frame_pc, base) or { continue }
		region := plan.region_at(address) or { continue }
		if frame.selected && frame.index == 0 {
			has_mapped_top = true
			if site := plan.returns.sites[hex_address(address)] {
				function := if site.target_slot != 0 {
					plan.returns.entries[frame.returned_target]
				} else {
					site.function
				}
				evidence := 'native_ssa_retained_after_return'
				values := read_retained_values(frame.returned, plan.retention[function].slots, evidence)
				if function != '' && (values.len > 0 || frame.returned_truncated) {
					returned = ReturnedSsa{
						evidence:  evidence
						function:  function
						thread:    frame.thread
						values:    values
						indirect:  site.target_slot != 0
						truncated: frame.returned_truncated
					}
				}
			}
		}
		offset := address - region.start
		evidence := if frame.retained_before_teardown {
			'native_ssa_retained_before_teardown'
		} else if frame.retained_after_teardown {
			'native_ssa_retained_after_teardown'
		} else {
			'native_ssa_retained_definition'
		}
		retained := read_retained_values(frame.retained, plan.retention[region.function].slots,
			evidence)
		pending := if reading := frame.pending {
			pending_retained_definition(reading, plan.writes, address)
		} else {
			none
		}
		if region.prologue {
			prologue := recover_prologue(frame, region, offset, plan.homes[region.function])
			if frame.selected {
				location = prologue.location
				location_error = ''
				if prologue.values.len > 0 {
					selected = prologue
				} else {
					reason = 'no argument home is established at this point in the prologue'
				}
			} else if prologue.values.len > 0 {
				result << prologue
			}
			continue
		}
		if frame.selected && frame.index == 0 {
			if probe := region.probe_location {
				location = Location{ function: probe.function, precision: probe.precision }
				location_error = ''
				// The probe may stop before writing its event. A prior event
				// with the same SSA ID cannot be identified as this occurrence.
				runtime_stop = none
			}
		}
		unwound_fallback := frame.selected && frame.index > 0 && plan.unmapped_caller && !has_mapped_top
		retained_location := Location{ function: region.function, precision: 'native_retained_frame' }
		snapshot := if region.retained_only {
			if frame.selected && frame.index == 0 {
				location = retained_location
				location_error = ''
				runtime_stop = none
			}
			StoppedSsa{ location: retained_location, thread: frame.thread, frame: frame.index }
		} else {
			bundle.recover_frame(frame, base, graph, plan.homes[region.function], region, offset,
				unwound_fallback) or {
				if frame.selected && frame.index == 0 {
					reason = err.msg()
				}
				if retained.len == 0 && pending == none && !frame.retained_truncated {
					continue
				}
				StoppedSsa{
					location: bundle.map_debugger_frame(pc, base, frame.index > 0) or { retained_location }
					thread:   frame.thread
					frame:    frame.index
				}
			}
		}
		mut current := snapshot.values.clone()
		if value := pending {
			if !current.any(it.value == value.value) {
				current << value
				current.sort(a.value < b.value)
			}
		}
		if current.len > 0 || retained.len > 0 || frame.retained_truncated {
			combined := StoppedSsa{
				...snapshot
				values:             current
				retained_values:    retained
				retained_truncated: frame.retained_truncated
			}
			if frame.selected && frame.index == 0 {
				selected = combined
			} else if unwound_fallback && selected == none {
				selected = combined
				location = snapshot.location
				location_error = ''
				if region.probe_phase != '' {
					location = Location{ function: snapshot.location.function, precision: snapshot.location.precision }
					runtime_stop = none
				}
			} else {
				if plan.all_frames {
					result << combined
				}
			}
		}
	}
	return Diagnosis{
		...report
		location:          location
		location_error:    location_error
		runtime_stop:      runtime_stop
		stopped_ssa:       selected
		stopped_frames:    result
		returned_ssa:      returned
		stopped_ssa_error: if selected == none && returned == none { reason } else { '' }
	}
}

fn sampled_stop_inputs(instruction SsaInstruction, readings map[int]RuntimeSsaValue, root_event int) []StoppedSsaValue {
	if instruction.op == 'phi' {
		return []
	}
	mut values := []StoppedSsaValue{}
	for operand in instruction.operands {
		if operand.role != 'use' || operand.kind !in ['instruction', 'argument', 'phi_result'] {
			continue
		}
		sample := readings[operand.id] or { continue }
		if sample.event <= 0 || sample.event >= root_event || values.any(it.value == operand.id) {
			continue
		}
		values << StoppedSsaValue{
			value:    operand.id
			bits:     sample.bits
			bytes:    sample.bytes
			storage:  'runtime_sample'
			argument: operand.kind == 'argument'
			evidence: 'native_ssa_sample_before_instruction'
			event:    sample.event
		}
	}
	return values
}

fn (snapshot StoppedSsa) with_sampled_inputs(inputs []StoppedSsaValue) StoppedSsa {
	mut values := snapshot.values.clone()
	mut positions := map[int]int{}
	for i, value in values {
		positions[value.value] = i
	}
	for input in inputs {
		index := positions[input.value] or {
			positions[input.value] = values.len
			values << input
			continue
		}
		if values[index].storage == 'rematerialized' {
			values[index] = input
		}
	}
	values.sort(a.value < b.value)
	return StoppedSsa{ ...snapshot, values: values }
}

fn with_sampled_stop_inputs(report Diagnosis, inputs []StoppedSsaValue, all_frames bool) Diagnosis {
	if inputs.len == 0 {
		return report
	}
	anchor := report.runtime_stop or { return report }
	location := report.location or { return report }
	sample_snapshot := StoppedSsa{
		evidence: 'native_ssa_samples_at_debugger_stop'
		location: location
		thread:   anchor.thread
		frame:    anchor.frame_idx
		values:   inputs
	}
	if anchor.caller {
		if !all_frames {
			return report
		}
		mut frames := report.stopped_frames.clone()
		for i, snapshot in frames {
			if snapshot.thread == anchor.thread && snapshot.frame == anchor.frame_idx
				&& snapshot.location.ssa_value == location.ssa_value {
				frames[i] = snapshot.with_sampled_inputs(inputs)
				return Diagnosis{ ...report, stopped_frames: frames }
			}
		}
		frames << sample_snapshot
		return Diagnosis{ ...report, stopped_frames: frames }
	}
	if snapshot := report.stopped_ssa {
		if snapshot.thread != anchor.thread || snapshot.frame != anchor.frame_idx
			|| snapshot.location.ssa_value != location.ssa_value {
			return report
		}
		return Diagnosis{ ...report, stopped_ssa: snapshot.with_sampled_inputs(inputs) }
	}
	return Diagnosis{ ...report, stopped_ssa: sample_snapshot, stopped_ssa_error: '' }
}

fn write_stopped_ssa(mut out strings.Builder, report Diagnosis) {
	mut snapshots := report.stopped_frames.clone()
	if selected := report.stopped_ssa {
		snapshots.insert(0, selected)
	}
	for snapshot in snapshots {
		out.writeln('  = recovered SSA in thread ${snapshot.thread}, frame #${snapshot.frame} (${snapshot.location.function})')
		for value in snapshot.values {
			source := if value.event > 0 {
				'${value.storage}, event ${value.event}'
			} else {
				value.storage
			}
			out.writeln('    %${value.value} = ${value.bits} (${value.bytes} bytes from ${source})')
		}
		if snapshot.retained_values.len > 0 {
			out.writeln('  = last completed SSA definitions in this frame')
			for value in snapshot.retained_values {
				if value.evidence == 'native_ssa_retained_after_teardown' {
					out.writeln('    %${value.value} = ${value.bits} (${value.bytes} bytes, verified after frame teardown)')
				} else {
					out.writeln('    %${value.value} = ${value.bits} (${value.bytes} bytes)')
				}
			}
		}
		if snapshot.retained_truncated {
			out.writeln('  = note: recovered SSA definitions exceeded the debugger capture limit')
		}
		if successor := snapshot.native_successor {
			out.writeln('  = recovered SSA before native successor %${successor.location.ssa_value}')
			for value in successor.values {
				out.writeln('    %${value.value} = ${value.bits} (${value.bytes} bytes from ${value.storage})')
			}
		}
	}
	if returned := report.returned_ssa {
		out.writeln('  = recovered SSA after return from ${returned.function} in thread ${returned.thread}')
		for value in returned.values {
			out.writeln('    %${value.value} = ${value.bits} (${value.bytes} bytes from the verified retired frame)')
		}
		if returned.truncated {
			out.writeln('  = note: recovered SSA definitions exceeded the debugger capture limit')
		}
	}
	if report.stopped_ssa_error != '' {
		out.writeln('  = note: stopped SSA values unavailable (${report.stopped_ssa_error})')
	}
}
