module main

import json2
import os

fn test_stopped_ssa_plan_preserves_a_zero_stack_argument_offset() {
	entry := NativeArgumentEntry{ ready: 36, stack_offset: 0, stack_adjusted: 4, frame_ready: 8 }
	encoded := json2.encode(entry)
	assert encoded.contains('"stack_offset":0')
}

fn test_control_flow_homes_allow_separate_machine_paths() {
	homes := NativeControlHomes{ prefix_through: 4, alternate_start: 13, alternate_through: 13 }
	assert homes.includes(4)
	assert !homes.includes(5)
	assert !homes.includes(12)
	assert homes.includes(13)
	assert !homes.includes(14)
}

fn test_recovery_plan_can_stop_at_a_mapped_instruction_without_a_home() {
	bundle := Bundle{
		image:        Image{ sections: [Section{ index: 1, address: 0x1000, size: 64 }] }
		native_homes: [NativeValueHome{ function: 'other', value: 7, snapshot_bytes: 8 }]
		ranges:       [
			PlacedRange{
				section:  1
				start:    0x10
				end:      0x18
				location: Location{ function: 'literal_site', ssa_opcode: 'call' }
			},
		]
	}
	plan := bundle.recovery_plan(false) or { panic(err) }
	region := plan.region_at(0x1013) or { panic('instruction is absent from the recovery plan') }
	assert region.function == 'literal_site'
	assert region.function !in plan.homes
}

fn test_stopped_literals_require_compiler_width_and_preserve_bits() {
	literal := SsaOperand{ id: 17, role: 'use', kind: 'constant', text: '-2', literal_bytes: 1 }
	negative := stopped_literal(literal) or { panic('no literal bits') }
	assert negative.bits == '0xfe' && negative.bytes == 1
	assert negative.evidence == 'compiler_ssa_literal'
	wide := stopped_literal(SsaOperand{ ...literal, text: '0xffff_ffff_ffff_ffff', literal_bytes: 8 }) or { panic('no wide literal') }
	assert wide.bits == '0xffffffffffffffff'
	assert stopped_literal(SsaOperand{ ...literal, text: '41suffix' }) == none
	assert stopped_literal(SsaOperand{ ...literal, literal_bytes: 0 }) == none
	assert stopped_literal(SsaOperand{ ...literal, kind: 'global' }) == none
}

fn test_stopped_result_requires_a_completed_definition_in_the_top_frame() {
	region := RecoveryRange{
		start:       0x100
		end:         0x110
		result_home: NativeResultHome{ ready: 8, bytes: 1, register: 'rax' }
	}
	frame := DebuggerValueFrame{ result_bits: '0xfe' }
	location := Location{ ssa_value: 15, ssa_opcode: 'xor' }
	assert stopped_result_value(frame, location, region, 7) == none
	assert stopped_result_value(frame, location, region, 16) == none
	assert stopped_result_value(DebuggerValueFrame{ ...frame, index: 1 }, location, region, 8) == none
	assert stopped_result_value(DebuggerValueFrame{ ...frame, result_bits: '0x1fe' }, location,
		region, 8) == none
	value := stopped_result_value(frame, location, region, 8) or { panic('missing completed result') }
	assert value.value == 15 && value.bits == '0xfe' && value.bytes == 1
	assert value.storage == 'result_register' && value.register == 'rax'
}

fn test_stopped_phi_transfer_uses_the_copy_destination() {
	region := RecoveryRange{
		start:         0x100
		end:           0x110
		transfer_home: NativeTransferHome{ value: 10, ready: 8, bytes: 8, register: 'x8' }
	}
	instruction := SsaInstruction{
		id:       90
		op:       'assign'
		operands: [SsaOperand{ id: 10, role: 'definition', kind: 'phi_result' },
			SsaOperand{ id: 11, role: 'use', kind: 'argument' }]
	}
	frame := DebuggerValueFrame{ transfer_bits: '0x28' }
	assert stopped_transfer_value(frame, instruction, region, 7) == none
	assert stopped_transfer_value(frame, instruction, region, 16) == none
	assert stopped_transfer_value(frame, SsaInstruction{ ...instruction, op: 'call' }, region,
		8) == none
	value := stopped_transfer_value(frame, instruction, region, 8) or { panic('missing phi transfer') }
	assert value.value == 10 && value.bits == '0x28' && value.register == 'x8'
}

fn test_aggregate_snapshot_rejects_escaped_slots_and_keeps_all_bytes() {
	load := SsaInstruction{ id: 14, function: 'probe', op: 'load' }
	use := SsaInstruction{
		id:       15
		function: 'probe'
		op:       'store'
		operands: [SsaOperand{ id: 14, role: 'use', kind: 'instruction' }]
	}
	loads := {
		14: PlacedRange{ aggregate_bytes: 16, location: Location{ function: 'probe' } }
	}
	graph := SsaGraph{ instructions: [load, use] }
	assert stable_aggregate_widths(graph, loads, {})[14] == 16
	escape := SsaInstruction{ ...use, op: 'get_element_ptr' }
	assert stable_aggregate_widths(SsaGraph{ instructions: [load, use, escape] }, loads,
		{}).len == 0
	assembly := SsaInstruction{ id: 16, function: 'probe', op: 'inline_asm' }
	assert stable_aggregate_widths(SsaGraph{ instructions: [load, use, assembly] }, loads,
		{}).len == 0
	home := NativeValueHome{ value: 14, frame_offset: -24, snapshot_aggregate_bytes: 16 }
	assert stopped_home_reading(home, DebuggerValue{ id: 14, bits: '0x11' }) == none
	bits := '0x0000000000000000fedcba9876543210'
	value := stopped_home_reading(home, DebuggerValue{ id: 14, bits: bits }) or {
		panic('missing aggregate bytes')
	}
	assert value.bits == bits && value.bytes == 16 && value.storage == 'frame_aggregate'
}

fn test_result_home_is_optional_and_bounded_by_the_machine_range() {
	image := Image{
		format:   'elf'
		sections: [Section{ index: 1, address: 0x1000, size: 64 }]
		symbols:  {
			'probe': Symbol{ section: 1, address: 0x1000 }
		}
	}
	legacy := json2.decode[RawRange]('{"function":"probe","symbol":"probe","start":4,"end":12,"value":3,"op":"xor"}') or {
		panic(err)
	}
	legacy_ranges := placed_ranges(image, [legacy]) or { panic(err) }
	assert legacy_ranges[0].result_home == none
	assert !json2.encode(legacy).contains('"result_home"')
	home := NativeResultHome{ ready: 4, bytes: 8, register: 'rax' }
	current := RawRange{ ...legacy, result_home: home }
	current_ranges := placed_ranges(image, [current]) or { panic(err) }
	assert (current_ranges[0].result_home or { panic('missing result home') }).ready == 4
	for invalid in [
		NativeResultHome{ ...home, ready: 0 },
		NativeResultHome{ ...home, ready: 8 },
		NativeResultHome{ ...home, bytes: 3 },
		NativeResultHome{ ...home, register: 'rdx' },
	] {
		placed_ranges(image, [RawRange{ ...current, result_home: invalid }]) or {
			assert err.msg().contains('invalid native result home')
			continue
		}
		assert false
	}
}

fn test_rematerialization_uses_integer_semantics_and_rejects_memory_dependencies() {
	argument := SsaOperand{ id: 1, role: 'use', kind: 'argument' }
	three := SsaOperand{ id: 2, role: 'use', kind: 'constant', text: '3', literal_bytes: 1 }
	xor := SsaInstruction{
		id:       10
		op:       'xor'
		function: 'test_f'
		operands: [argument, three]
	}
	input := SsaOperand{ id: 10, role: 'use', kind: 'instruction' }
	root := SsaInstruction{ id: 20, op: 'ret', function: 'test_f', operands: [input] }
	graph := SsaGraph{ instructions: [xor, root] }
	homes := {
		10: NativeValueHome{ snapshot_bytes: 1 }
	}
	observation := StoppedSsaValue{ value: 1, bits: '0xfe', bytes: 1, argument: true, storage: 'frame_slot' }
	values := rematerialized_stop_inputs(graph, root, homes, [observation])
	assert values.len == 1 && values[0].bits == '0xfd'
	assert values[0].evidence == 'derived_ssa_integer'
	assert rematerialized_stop_inputs(graph, root, homes, []).len == 0
	load := SsaInstruction{ ...xor, op: 'load', operands: [argument] }
	assert rematerialized_stop_inputs(SsaGraph{ instructions: [load, root] }, root, homes,
		[observation]).len == 0
}

fn test_sampled_stop_inputs_keep_only_observed_operands_and_preserve_debugger_values() {
	instruction := SsaInstruction{
		id:       10
		block:    1
		op:       'inline_asm'
		function: 'sampled'
		operands: [
			SsaOperand{ id: 1, role: 'use', kind: 'argument' },
			SsaOperand{ id: 2, role: 'use', kind: 'instruction' },
			SsaOperand{ id: 3, role: 'use', kind: 'instruction' },
			SsaOperand{ id: 4, role: 'definition', kind: 'phi_result' },
		]
	}
	readings := {
		1: RuntimeSsaValue{ bits: '0x12', bytes: 8, event: 4 }
		2: RuntimeSsaValue{ bits: '0x31', bytes: 8, event: 8 }
		3: RuntimeSsaValue{ bits: '0x33', bytes: 8, event: 10 }
		4: RuntimeSsaValue{ bits: '0x34', bytes: 8, event: 7 }
	}
	inputs := sampled_stop_inputs(instruction, readings, 10)
	assert inputs.map(it.value) == [1, 2]
	assert inputs[0].argument && inputs[1].evidence == 'native_ssa_sample_before_instruction'
	assert sampled_stop_inputs(SsaInstruction{ ...instruction, op: 'phi' }, readings, 10).len == 0
	location := Location{ function: 'sampled', ssa_value: 10, ssa_opcode: 'inline_asm' }
	report := Diagnosis{
		location:     location
		runtime_stop: RuntimeStopAnchor{ frame: 0x1200, thread: 3 }
		stopped_ssa:  StoppedSsa{
			location: location
			thread:   3
			values:   [StoppedSsaValue{ value: 1, bits: '0x13', storage: 'register' }]
		}
	}
	merged := with_sampled_stop_inputs(report, inputs, false).stopped_ssa or { panic('no stop values') }
	assert merged.values[0].bits == '0x13' && merged.values[0].storage == 'register'
	assert merged.values[1].bits == '0x31' && merged.values[1].event == 8
	recovered := with_sampled_stop_inputs(Diagnosis{ ...report, stopped_ssa: none }, inputs,
		false).stopped_ssa or { panic('no sampled stop values') }
	assert recovered.evidence == 'native_ssa_samples_at_debugger_stop'
	assert recovered.values[0].bits == '0x12'
}

fn test_return_register_recovery_checks_the_final_ssa_operand() {
	location := Location{ function: 'f', ssa_value: 10, ssa_opcode: 'ret' }
	graph := SsaGraph{
		instructions: [
			SsaInstruction{
				id:       10
				op:       'ret'
				function: 'f'
				operands: [SsaOperand{ id: 7, role: 'use', kind: 'argument' }]
			},
		]
	}
	home := NativeReturnHome{ value: 7, bytes: 1, register: 'rax' }
	value := stopped_return_value(DebuggerValueFrame{ return_bits: '0xfe' }, location, graph,
		home) or { panic(err) }
	assert value.value == 7 && value.bits == '0xfe' && value.argument
	assert value.storage == 'return_register'
	mismatched := stopped_return_value(DebuggerValueFrame{ return_bits: '0xfe' }, location, graph,
		NativeReturnHome{ ...home, value: 6 }) or {
		assert err.msg().contains('disagrees')
		StoppedSsaValue{}
	}
	assert mismatched.storage == ''
	unmasked := stopped_return_value(DebuggerValueFrame{ return_bits: '0x1fe' }, location, graph,
		home) or {
		assert err.msg().contains('width')
		StoppedSsaValue{}
	}
	assert unmasked.storage == ''
}

fn test_stopped_ssa_liveness_treats_phi_inputs_as_edge_uses() {
	graph := SsaGraph{
		instructions: [
			SsaInstruction{ id: 10, block: 1, op: 'add', function: 'f' },
			SsaInstruction{ id: 11, block: 1, op: 'jmp', function: 'f' },
			SsaInstruction{ id: 20, block: 2, op: 'add', function: 'f' },
			SsaInstruction{ id: 21, block: 2, op: 'jmp', function: 'f' },
			SsaInstruction{
				id:       30
				block:    3
				op:       'phi'
				function: 'f'
				operands: [
					SsaOperand{ id: 10, role: 'use' },
					SsaOperand{ id: 1, role: 'block' },
					SsaOperand{ id: 20, role: 'use' },
					SsaOperand{ id: 2, role: 'block' },
				]
			},
			SsaInstruction{
				id:       31
				block:    3
				op:       'ret'
				function: 'f'
				operands: [SsaOperand{ id: 30, role: 'use' }]
			},
		]
		blocks:       [
			SsaBlock{ id: 1, function: 'f', instructions: [10, 11], successors: [3] },
			SsaBlock{ id: 2, function: 'f', instructions: [20, 21], successors: [3] },
			SsaBlock{ id: 3, function: 'f', instructions: [30, 31] },
		]
	}
	homes := {
		10: NativeValueHome{}
		20: NativeValueHome{}
		30: NativeValueHome{}
	}
	left := recover_live_values(graph, Location{ function: 'f', ssa_value: 11, ssa_opcode: 'jmp' }, homes) or { panic(err) }
	assert left == {
		10: true
	}
	before := recover_live_values(graph, Location{ function: 'f', ssa_value: 10, ssa_opcode: 'add' }, homes) or { panic(err) }
	assert before.len == 0
	after := recover_live_values(graph,
		Location{ function: 'f', ssa_value: 10, ssa_opcode: 'add' }, homes,
		after: true
	) or { panic(err) }
	assert after == left
	join := recover_live_values(graph, Location{ function: 'f', ssa_value: 31, ssa_opcode: 'ret' }, homes) or { panic(err) }
	assert join == {
		30: true
	}
}

fn test_elf_stop_anchor_requires_a_sized_function_inside_its_executable_section() {
	img := Image{
		sections: [Section{ index: 1, address: 0x1000, size: 64 }]
		symbols:  {
			'helper': Symbol{ section: 1, address: 0x1010, size: 8 }
			'empty':  Symbol{ section: 1, address: 0x1020 }
			'bad':    Symbol{ section: 1, address: 0x1030, size: 17 }
		}
	}
	assert img.unmapped_function_anchor(0x1017) or { panic('no anchor') } == 0x1010
	assert img.unmapped_function_anchor(0x1018) == none
	assert img.unmapped_function_anchor(0x1020) == none
	assert img.unmapped_function_anchor(0x1030) == none
}

fn test_probe_windows_leave_source_ranges_and_the_prologue_separate() {
	source := PlacedRange{
		section:        1
		start:          24
		end:            32
		function_start: 8
		location:       Location{ function: 'f', ssa_value: 3, ssa_opcode: 'call' }
	}
	window := NativeRecoveryWindow{
		function: 'f'
		symbol:   'f'
		start:    8
		end:      16
		value:    3
		op:       'call'
		phase:    'before'
	}
	bundle := Bundle{
		manifest:        Manifest{ options: BuildOptions{ backend: 'amd64', trace_runtime: true } }
		image:           Image{
			format:   'elf'
			sections: [Section{ index: 1, address: 0x1000, size: 64 }]
			symbols:  {
				'f': Symbol{ section: 1, address: 0x1008 }
			}
		}
		ranges:          [source]
		native_recovery: [window]
		native_homes:    [
			NativeValueHome{
				function:          'f'
				value:             1
				snapshot_bytes:    8
				snapshot_argument: true
				argument_entry:    NativeArgumentEntry{ ready: 4 }
			},
		]
	}
	plan := bundle.recovery_plan(false) or { panic(err) }
	prologue := plan.region_at(0x100f) or { panic('no prologue') }
	assert prologue.prologue && prologue.end == 0x1010
	probe := plan.region_at(0x1012) or { panic('no probe') }
	assert probe.probe_phase == 'before' && probe.end == 0x1018
	assert bundle.match_range(1, 0x12) == none
	assert bundle.match_range(1, 0x18) != none
	bad := Bundle{ ...bundle, native_recovery: [window, window] }
	bad.recovery_plan(false) or {
		assert err.msg().contains('overlapping')
		return
	}
	assert false
}

const stopped_unmapped_fixture = 'module main

#flag @DIR/helper.o
fn C.vguard_fixture_dispatch(value u64) u64

@[noinline]
fn probe(value u64) u64 {
	returned := C.vguard_fixture_dispatch(value + 5)
	return returned ^ value
}

fn main() {
	assert probe(42) == 3
}
'

fn test_gdb_recovers_values_outside_the_native_source_map() {
	compiler := os.getenv('VGUARD_TEST_COMPILER')
	arch := $if amd64 { 'amd64' } $else $if arm64 { 'arm64' } $else { '' }
	if compiler == '' || os.user_os() != 'linux' || arch == '' {
		return
	}
	recovery_test_gdb() or { return }
	clang := executable('clang') or { panic(err) }
	dir := temp_directory() or { panic(err) }
	defer { os.rmdir_all(dir) or {} }
	source := os.join_path(dir, 'fixture.v')
	helper := os.join_path(dir, 'helper.c')
	os.write_file(source, stopped_unmapped_fixture) or { panic(err) }
	os.write_file(helper, 'unsigned long vguard_fixture_dispatch(unsigned long value) { return value - 6; }\n') or {
		panic(err)
	}
	object := capture(Command{
		executable: clang
		args:       ['-c', helper, '-o', os.join_path(dir, 'helper.o')]
	}) or { panic(err) }
	assert object.status == 'exited' && object.exit_code == 0, object.stderr
	for prod in [false, true] {
		path := build(BuildOptions{
			source:        source
			compiler:      os.real_path(compiler)
			backend:       arch
			target:        'linux/' + arch
			prod:          prod
			trace_runtime: true
			args:          ['-cc', 'clang', '-gc', 'none']
		}, os.join_path(dir, 'build-${prod}'), false) or { panic(err) }
		bundle := open_bundle(path) or { panic(err) }
		call := bundle.ranges.filter(it.location.function == 'probe' && it.location.ssa_opcode == 'call')
		assert call.len == 1
		for phase in ['before', 'after'] {
			windows := bundle.native_recovery.filter(it.function == 'probe'
				&& it.value == call[0].location.ssa_value && it.phase == phase)
			assert windows.len == 1
			window := windows[0]
			symbol := bundle.image.symbols[window.symbol] or { panic('missing probe symbol') }
			pc := symbol.address + u64(window.start)
			if _ := bundle.resolve_address(pc) {
				assert false, 'runtime probe must stay outside the source map'
			}
			report := bundle.run(ExecutionCase{}, recover_ssa: true, stop_at: pc) or { panic(err) }
			assert report.kind == 'stopped'
			location := report.location or { panic('missing stop location') }
			snapshot := report.stopped_ssa or { panic(report.stopped_ssa_error) }
			assert location.ssa_value == -1 && snapshot.location.precision == 'native_probe_${phase}_ssa'
			assert snapshot.location.ssa_value == window.value && snapshot.location.file == ''
			assert snapshot.evidence == 'debugger_at_stop'
			assert snapshot.values.any(it.argument && it.bits == '0x2a')
			result := snapshot.values.filter(it.value == window.value)
			if phase == 'before' {
				assert result.len == 0
			} else {
				assert result.len == 1 && result[0].bits == '0x29'
			}
		}
		foreign := bundle.image.symbols['vguard_fixture_dispatch'] or { panic('missing external helper') }
		assert foreign.size > 0
		external := bundle.run(ExecutionCase{}, recover_ssa: true, stop_at: foreign.address) or {
			panic(err)
		}
		assert external.kind == 'stopped'
		snapshot := external.stopped_ssa or { panic(external.stopped_ssa_error) }
		assert snapshot.frame > 0 && snapshot.location.function == 'probe'
		assert snapshot.values.any(it.argument && it.bits == '0x2a')
		assert snapshot.values.all(it.value != call[0].location.ssa_value)
	}
}

const stopped_ssa_fixture = 'module main

@[noinline]
fn pause_site(left u64, right u64) u64 {
	sum := left + right
	return sum ^ left
}

@[noinline]
fn completed_unspilled(left u64, right u64) u64 {
	\$if arm64 {
		asm arm64 {
			nop
		}
	}
	return left ^ right
}

@[noinline]
fn completed_load(pointer &u64) u64 {
	\$if amd64 {
		asm amd64 {
			nop
		}
	} \$else {
		asm arm64 {
			nop
		}
	}
	return unsafe { *pointer }
}

@[noinline]
fn caller(value u64) u64 {
	return pause_site(value, 2) + value
}

@[noinline]
fn immediate() i8 {
	return i8(-2)
}

@[noinline]
fn with_literal(value u64) u64 {
	return value ^ u64(0x1122334455667788)
}

@[noinline]
fn float32_return(value f32) f32 {
	return value + f32(0.25)
}

@[noinline]
fn float64_return(value f64) f64 {
	return value - 0.25
}

@[noinline]
fn branch_probe(left u64, right u64, choice bool) u64 {
	sum := left + right
	if choice {
		println(left)
		return sum + left
	}
	println(right)
	return sum + right
}

@[noinline]
fn spread(a u64, b u64, c u64, d u64, e u64, f u64, g u64, h u64, i u64) u64 {
	return a + b + c + d + e + f + g + h + i
}

fn main() {
	assert completed_unspilled(42, 3) == 41
	value := u64(0xfedcba9876543210)
	assert completed_load(&value) == value
	assert caller(40) == 42
	assert immediate() == -2
	assert with_literal(1) == u64(0x1122334455667789)
	assert float32_return(f32(1.25)) == f32(1.5)
	assert float64_return(-1.25) == -1.5
	assert branch_probe(40, 2, false) == 44
	assert branch_probe(40, 2, true) == 82
	assert spread(11, 12, 13, 14, 15, 16, 17, 18, 19) == 135
}
'

fn recovery_test_gdb() ?string {
	gdb := executable('gdb') or { return none }
	// Containers that translate machine instructions may lack ptrace register support.
	probe := capture(Command{
		executable: gdb
		args:       ['--nx', '--batch', '-ex', 'set disable-randomization off', '-ex', 'starti',
			'--args', '/bin/true']
	}) or { return none }
	if !probe.stdout.contains('Program stopped.') {
		return none
	}
	return gdb
}

fn test_gdb_recovers_a_live_result_and_arguments_at_a_requested_native_stop() {
	compiler := os.getenv('VGUARD_TEST_COMPILER')
	arch := $if amd64 { 'amd64' } $else $if arm64 { 'arm64' } $else { '' }
	if compiler == '' || os.user_os() != 'linux' || arch == '' {
		return
	}
	gdb := recovery_test_gdb() or { return }
	dir := temp_directory() or { panic(err) }
	defer { os.rmdir_all(dir) or {} }
	source := os.join_path(dir, 'recovery.v')
	os.write_file(source, stopped_ssa_fixture) or { panic(err) }
	for prod in [false, true] {
		path := build(BuildOptions{
			source:   source
			compiler: os.real_path(compiler)
			backend:  arch
			target:   'linux/' + arch
			prod:     prod
			args:     ['-gc', 'none']
		}, os.join_path(dir, 'build-${prod}'), false, trace_ssa: true) or { panic(err) }
		bundle := open_bundle(path) or { panic(err) }
		xor := bundle.ranges.filter(it.location.function == 'pause_site' && it.location.ssa_opcode == 'xor')
		assert xor.len > 0
		section := bundle.image.section(xor[0].section) or { panic(err) }
		address := section.address + xor[0].start
		legacy := bundle.run(ExecutionCase{}) or { panic(err) }
		assert legacy.kind == 'exited' && legacy.outcome.exit_code == 0
		assert !json2.encode(legacy).contains('"stopped_ssa"')
		report := bundle.run(ExecutionCase{}, recover_ssa: true, stop_at: address, stack: true) or { panic(err) }
		assert report.kind == 'stopped', report.location_error
		assert report.outcome.status == 'stopped' && report.outcome.exit_code == -1
		snapshot := report.stopped_ssa or { panic(report.stopped_ssa_error) }
		assert snapshot.location.function == 'pause_site' && snapshot.location.ssa_opcode == 'xor'
		assert snapshot.values.any(it.bits == '0x2a' && it.bytes == 8)
		assert snapshot.values.any(it.bits == '0x28' && it.argument)
		assert report.stopped_frames.any(it.location.function == 'caller' && it.values.any(it.bits == '0x28' && it.argument))

		for function, expected in {
			'completed_unspilled': '0x29'
			'completed_load':      '0xfedcba9876543210'
		} {
			// The dereference column distinguishes the value load from a reload of its pointer.
			results := bundle.ranges.filter(it.location.function == function
				&& (it.location.ssa_opcode == 'xor'
					|| (it.location.ssa_opcode == 'load' && it.location.column == 18)))
			assert results.len == 1, function
			result_range := results[0]
			result_home := result_range.result_home or { panic('missing scratch result location') }
			result_section := bundle.image.section(result_range.section) or { panic(err) }
			result_start := result_section.address + result_range.start
			before_result := bundle.run(ExecutionCase{}, recover_ssa: true, stop_at: result_start) or {
				panic(err)
			}
			before_values := before_result.stopped_ssa or { panic(before_result.stopped_ssa_error) }
			assert before_values.values.all(it.value != result_range.location.ssa_value)
			after_result := bundle.run(ExecutionCase{},
				recover_ssa: true
				stop_at:     result_start +
					u64(result_home.ready)
			) or { panic(err) }
			after_values := after_result.stopped_ssa or { panic(after_result.stopped_ssa_error) }
			assert after_values.location.ssa_value == result_range.location.ssa_value
			assert after_values.values.any(it.value == result_range.location.ssa_value
				&& it.bits == expected && it.storage == 'result_register'
				&& it.register == result_home.register), json2.encode(after_values)
		}

		plan := bundle.recovery_plan(false) or { panic(err) }
		graph := bundle.read_ssa_graph() or { panic(err) }
		literal_ops := graph.instructions.filter(it.function == 'with_literal'
			&& it.operands.any(it.literal_bytes == 8
				&& (stopped_literal(it) or { StoppedSsaValue{} }).bits == '0x1122334455667788'))
		assert literal_ops.len == 1
		literal_ranges := bundle.ranges.filter(it.location.ssa_value == literal_ops[0].id)
		assert literal_ranges.len == 1
		literal_range := literal_ranges[0]
		literal_section := bundle.image.section(literal_range.section) or { panic(err) }
		literal_stop := bundle.run(ExecutionCase{},
			recover_ssa: true
			stop_at:     literal_section.address + literal_range.start
		) or { panic(err) }
		literal_values := literal_stop.stopped_ssa or { panic(literal_stop.stopped_ssa_error) }
		assert literal_values.values.any(it.bits == '0x1122334455667788' && it.bytes == 8
			&& it.evidence == 'compiler_ssa_literal'), json2.encode(literal_values)

		branches := bundle.ranges.filter(it.location.function == 'branch_probe'
			&& it.location.ssa_opcode == 'br')
		assert branches.len == 1
		branch_section := bundle.image.section(branches[0].section) or { panic(err) }
		branch_start := branch_section.address + branches[0].start
		branch_end := branch_section.address + branches[0].end
		disassembly := capture(Command{
			executable: gdb
			args:       ['--nx', '--batch', '-iex', 'set auto-load off', '-ex',
				'python print(hex(gdb.selected_inferior().architecture().disassemble(${branch_start}, count=2)[1]["addr"]))',
				bundle.artifact]
		}) or { panic(err) }
		branch_stop := parse_address(disassembly.stdout.trim_space()) or { panic(disassembly.stdout + disassembly.stderr) }
		assert branch_stop > branch_start && branch_stop < branch_end
		boundaries := branches[0].control_homes or { panic('missing stable branch prefix') }
		assert boundaries.includes(branch_stop - branch_start)
		branch_snapshot := bundle.run(ExecutionCase{}, recover_ssa: true, stop_at: branch_stop) or {
			panic(err)
		}
		assert branch_snapshot.kind == 'stopped'
		branch_values := branch_snapshot.stopped_ssa or { panic(branch_snapshot.stopped_ssa_error) }
		assert branch_values.location.ssa_opcode == 'br'
		assert branch_values.values.any(it.bits == '0x28' && it.bytes == 8 && it.argument)
		assert branch_values.values.any(it.bits == '0x0' && it.bytes == 1)
		if prod {
			assert branch_values.values.any(it.bits == '0x2a' && it.bytes == 8 && !it.argument), json2.encode(branch_values)
		}

		prologue := plan.ranges.filter(it.prologue && it.function == 'spread')
		assert prologue.len == 1
		entry := bundle.run(ExecutionCase{}, recover_ssa: true, stop_at: prologue[0].start) or {
			panic(err)
		}
		assert entry.kind == 'stopped', entry.location_error
		entry_location := entry.location or { panic(entry.location_error) }
		assert entry_location.precision == 'function_prologue' && entry_location.function == 'spread'
		entry_values := entry.stopped_ssa or { panic(entry.stopped_ssa_error) }
		assert entry_values.values.len == 9
		assert entry_values.values.all(it.argument)
		assert entry_values.values.any(it.bits == '0xb' && it.storage == 'incoming_register')
		assert entry_values.values.any(it.bits == '0x13' && it.storage == 'incoming_stack')
		if !prod {
			misaligned := bundle.run(ExecutionCase{},
				recover_ssa: true
				stop_at:     prologue[0].start + 1
			) or {
				assert err.msg().contains('instruction boundary')
				Diagnosis{}
			}
			assert misaligned.kind == ''
		}

		mut spills := []int{}
		for home in plan.homes['spread'] {
			if abi := home.argument_entry {
				spills << abi.ready
			}
		}
		spills.sort()
		assert spills.len == 9 && prologue[0].start + u64(spills[0]) < prologue[0].end
		partial := bundle.run(ExecutionCase{},
			recover_ssa: true
			stop_at:     prologue[0].start +
				u64(spills[0])
		) or { panic(err) }
		partial_values := partial.stopped_ssa or { panic(partial.stopped_ssa_error) }
		assert partial_values.values.len == 9
		assert partial_values.values.any(it.bits == '0xb' && it.storage in [
			'frame_slot',
			'register',
		])
		assert partial_values.values.any(it.bits == '0xc' && it.storage == 'incoming_register')
		assert partial_values.values.any(it.bits == '0x13' && it.storage == 'incoming_stack')

		ret := plan.ranges.filter(it.function == 'pause_site' && it.recovery_prefix > 0)
		assert ret.len == 1
		before_restore := bundle.run(ExecutionCase{},
			recover_ssa: true
			stop_at:     ret[0].start +
				u64(ret[0].recovery_prefix)
		) or { panic(err) }
		live_return := before_restore.stopped_ssa or { panic(before_restore.stopped_ssa_error) }
		assert live_return.location.ssa_opcode == 'ret'
		assert live_return.values.any(it.bits == '0x2' && !it.argument)
		native_ret_size := if arch == 'arm64' { u64(4) } else { u64(1) }
		after_restore := bundle.run(ExecutionCase{},
			recover_ssa: true
			stop_at:     ret[0].end -
				native_ret_size
		) or { panic(err) }
		assert after_restore.kind == 'stopped'
		returned := after_restore.stopped_ssa or { panic(after_restore.stopped_ssa_error) }
		expected_register := if arch == 'amd64' { 'rax' } else { 'x0' }
		assert returned.values.len == 1
		assert returned.values[0].bits == '0x2'
		assert returned.values[0].storage == 'return_register'
		assert returned.values[0].register == expected_register
		assert returned.values[0].value == (ret[0].return_home or { panic('missing native return home') }).value

		constant_return := plan.ranges.filter(it.function == 'immediate' && it.return_home != none)
		assert constant_return.len == 1
		constant_stop := bundle.run(ExecutionCase{},
			recover_ssa: true
			stop_at:     constant_return[0].end -
				native_ret_size
		) or { panic(err) }
		constant := constant_stop.stopped_ssa or { panic(constant_stop.stopped_ssa_error) }
		assert constant.values.len == 1
		assert constant.values[0].bits == '0xfe' && constant.values[0].bytes == 1
		assert constant.values[0].storage == 'return_register'

		for function, bits in {
			'float32_return': '0x3fc00000'
			'float64_return': '0xbff8000000000000'
		} {
			ranges := plan.ranges.filter(it.function == function && it.return_home != none)
			assert ranges.len == 1
			home := ranges[0].return_home or { panic('missing float return home') }
			float_stop := bundle.run(ExecutionCase{},
				recover_ssa: true
				stop_at:     ranges[0].end - native_ret_size
			) or { panic(err) }
			sample := float_stop.stopped_ssa or { panic(float_stop.stopped_ssa_error) }
			width := if function == 'float32_return' { 4 } else { 8 }
			register := if arch == 'amd64' {
				'rax'
			} else if width == 4 {
				's0'
			} else {
				'd0'
			}
			assert sample.location.function == function
			assert sample.values.len == 1
			assert sample.values[0].storage == 'return_register'
			assert sample.values[0].register == register
			assert sample.values[0].value == home.value
			assert sample.values[0].bytes == width && sample.values[0].bits == bits
		}
	}
}

const stopped_transfer_fixture = 'module main

struct Triple {
	a u64
	b u64
	c u64
}

@[noinline]
fn returning(value u64) u64 {
	return value ^ 3
}

@[noinline]
fn call_probe(value u64) u64 {
	return returning(value) + 1
}

@[noinline]
fn phi_probe(left u64, right u64, choose bool) u64 {
	\$if arm64 {
		asm arm64 {
			nop
		}
	}
	mut chosen := u64(0)
	if choose {
		println(left)
		chosen = left
	} else {
		println(right)
		chosen = right
	}
	return chosen ^ 8
}

@[noinline]
fn copy_probe(dst &Triple, src &Triple) {
	unsafe { *dst = *src }
}

fn main() {
	assert call_probe(42) == 42
	assert phi_probe(17, 37, true) == 25
	assert phi_probe(17, 37, false) == 45
	source := Triple{ a: 0x11, b: 0xfedcba9876543210, c: 0x55 }
	mut destination := Triple{}
	copy_probe(&destination, &source)
	assert destination == source
}
'

fn expect_completed_stop_value(bundle &Bundle, before PlacedRange, after PlacedRange, offset int, expected StoppedSsaValue) {
	before_section := bundle.image.section(before.section) or { panic(err) }
	before_stop := bundle.run(ExecutionCase{},
		recover_ssa: true
		stop_at:     before_section.address + before.start
	) or { panic(err) }
	assert before_stop.kind == 'stopped'
	before_values := before_stop.stopped_ssa or { StoppedSsa{} }
	assert before_values.values.all(it.value != expected.value), json2.encode(before_values)

	after_section := bundle.image.section(after.section) or { panic(err) }
	after_stop := bundle.run(ExecutionCase{},
		recover_ssa: true
		stop_at:     after_section.address + after.start + u64(offset)
	) or { panic(err) }
	assert after_stop.kind == 'stopped'
	snapshot := after_stop.stopped_ssa or { panic(after_stop.stopped_ssa_error) }
	assert snapshot.location.ssa_value == after.location.ssa_value
	assert snapshot.evidence == 'debugger_at_stop'
	observed := snapshot.values.filter(it.value == expected.value)
	assert observed.len == 1, json2.encode(snapshot)
	assert observed[0].bits == expected.bits && observed[0].bytes == expected.bytes
	assert observed[0].storage == expected.storage && observed[0].register == expected.register
}

fn test_gdb_recovers_a_call_result_phi_copies_and_aggregate_load_at_machine_boundaries() {
	compiler := os.getenv('VGUARD_TEST_COMPILER')
	arch := $if amd64 { 'amd64' } $else $if arm64 { 'arm64' } $else { '' }
	if compiler == '' || os.user_os() != 'linux' || arch == '' {
		return
	}
	recovery_test_gdb() or { return }
	dir := temp_directory() or { panic(err) }
	defer { os.rmdir_all(dir) or {} }
	source := os.join_path(dir, 'transfer.v')
	os.write_file(source, stopped_transfer_fixture) or { panic(err) }
	phi_inputs := {
		'left':  '0x11'
		'right': '0x25'
	}
	for prod in [false, true] {
		path := build(BuildOptions{
			source:   source
			compiler: os.real_path(compiler)
			backend:  arch
			target:   'linux/' + arch
			prod:     prod
			args:     ['-gc', 'none']
		}, os.join_path(dir, 'build-${prod}'), false, trace_ssa: true) or { panic(err) }
		bundle := open_bundle(path) or { panic(err) }
		graph := bundle.read_ssa_graph() or { panic(err) }
		calls := bundle.ranges.filter(it.location.function == 'call_probe' && it.location.ssa_opcode == 'call')
		assert calls.len == 1
		call := calls[0]
		offset := if arch == 'amd64' {
			home := call.result_home or { panic('missing rax call result') }
			home.ready
		} else {
			home := call.transfer_home or { panic('missing x0 call result') }
			home.ready
		}
		expect_completed_stop_value(bundle, call, call, offset, StoppedSsaValue{
			value:    call.location.ssa_value
			bits:     '0x29'
			bytes:    8
			storage:  'result_register'
			register: if arch == 'amd64' { 'rax' } else { 'x0' }
		})

		loads := bundle.ranges.filter(it.location.function == 'copy_probe' && it.aggregate_bytes == 24)
		assert loads.len == 1
		load := loads[0]
		stores := graph.instructions.filter(it.function == 'copy_probe' && it.op == 'store'
			&& it.operands[0].id == load.location.ssa_value)
		assert stores.len == 1
		ranges := bundle.ranges.filter(it.location.ssa_value == stores[0].id)
		assert ranges.len == 1
		expect_completed_stop_value(bundle, load, ranges[0], 0, StoppedSsaValue{
			value:   load.location.ssa_value
			bits:    '0x0000000000000055fedcba98765432100000000000000011'
			bytes:   24
			storage: 'frame_aggregate'
		})
		if prod {
			transfers := bundle.ranges.filter(it.location.function == 'phi_probe' && it.transfer_home != none)
			assert transfers.len == 2
			for range in transfers {
				home := range.transfer_home or { panic('missing phi transfer home') }
				instruction := stopped_instruction(graph, range.location) or { panic(err) }
				bits := phi_inputs[instruction.operands[1].text] or { panic('unexpected phi operand') }
				expect_completed_stop_value(bundle, range, range, home.ready, StoppedSsaValue{
					value:    home.value
					bits:     bits
					bytes:    8
					storage:  'result_register'
					register: if arch == 'amd64' { 'rax' } else { 'x8' }
				})
			}
		}
	}
}

fn test_native_prologue_uses_symbol_bounds_without_a_source_range() {
	entry := NativeArgumentEntry{
		ready:             20
		register:          'x2'
		next_register:     'x3'
		aggregate_bytes:   16
		preserve_register: true
	}
	bundle := Bundle{
		manifest:         Manifest{ options: BuildOptions{ backend: 'arm64' } }
		image:            Image{
			format:   'elf'
			sections: [Section{ index: 1, address: 0x1000, size: 64 }]
			symbols:  {
				'f': Symbol{ section: 1, address: 0x1008, size: 32 }
			}
		}
		native_prologues: [NativePrologue{ function: 'f', symbol: 'f', end: 24 }]
		native_homes:     [NativeValueHome{
			function:          'f'
			value:             7
			frame_offset:      -32
			snapshot_argument: true
			argument_entry:    entry
		}]
	}
	plan := bundle.recovery_plan(false) or { panic(err) }
	assert bundle.match_range(1, 0x1c) == none
	region := plan.region_at(0x101c) or { panic('missing prologue') }
	assert region.prologue && region.end == 0x1020
	assert plan.region_at(0x1020) == none
	bits := '0x112233445566778899aabbccddeeff00'
	frame := DebuggerValueFrame{ thread: 1, values: [DebuggerValue{ id: 7, bits: bits }] }
	before := recover_prologue(frame, region, 16, plan.homes['f']).values
	assert before.len == 1 && before[0].bytes == 16 && before[0].bits == bits
	assert before[0].storage == 'incoming_register_pair' && before[0].register == 'x2'
	assert before[0].argument && before[0].frame_offset == none
	after := recover_prologue(frame, region, 20, plan.homes['f']).values
	assert after.len == 1 && after[0].storage == 'frame_aggregate'
	assert after[0].bits == bits && after[0].argument && after[0].frame_offset == ?int(-32)
	assert_native_prologue_rejected(Bundle{
		...bundle
		native_prologues: [
			NativePrologue{ function: 'f', symbol: 'f', end: 33 },
		]
	})
}

fn assert_native_prologue_rejected(bundle Bundle) {
	bundle.recovery_plan(false) or {
		assert err.msg().contains('invalid native prologue')
		return
	}
	assert false
}

fn test_native_edge_recovery_uses_the_selected_successor_after_its_phi_definitions() {
	branch := SsaInstruction{ id: 12, block: 1, function: 'f', op: 'br' }
	graph := SsaGraph{
		blocks:       [
			SsaBlock{ id: 1, function: 'f', instructions: [12], successors: [2, 3] },
			SsaBlock{ id: 2, function: 'f', instructions: [15, 16] },
			SsaBlock{ id: 3, function: 'f', instructions: [19] },
		]
		instructions: [
			branch,
			SsaInstruction{ id: 15, block: 2, function: 'f', op: 'phi' },
			SsaInstruction{ id: 16, block: 2, function: 'f', op: 'ret' },
			SsaInstruction{ id: 19, block: 3, function: 'f', op: 'ret' },
		]
	}
	left := edge_recovery_location(graph, branch, 2) or { panic(err) }
	right := edge_recovery_location(graph, branch, 3) or { panic(err) }
	assert left.ssa_value == 16 && right.ssa_value == 19
	assert left.precision == 'native_edge_before_successor'
}

const stopped_abi_fixture = 'module main

struct Pair {
	lo u64
	hi u64
}

struct Triple {
	lo u64
	mid u64
	hi u64
}

@[noinline]
fn inspect_abi(pair Pair, triple Triple, a u64, b u64, c u64, d u64, e u64, f u64, g u64, h u64, stack_pair Pair, stack_triple Triple) u64 {
	return pair.lo + pair.hi + triple.lo + triple.mid + triple.hi + a + b + c + d + e + f + g + h +
		stack_pair.lo + stack_pair.hi + stack_triple.lo + stack_triple.mid + stack_triple.hi
}

@[noinline]
fn plus_one(v u64) u64 {
	return v + 1
}

@[noinline]
fn plus_two(v u64) u64 {
	return v + 2
}

@[noinline]
fn selected_edge(left u64, right u64, cond bool) u64 {
	mut res := u64(0)
	if cond {
		res = plus_one(left)
	} else {
		res = plus_two(right)
	}
	return res ^ 7
}

fn main() {
	answer := inspect_abi(Pair{0x1122, 0x3344}, Triple{0x5566, 0x7788, 0x99aa}, 1, 2, 3, 4, 5, 6, 7, 8,
		Pair{0xbbcc, 0xddee}, Triple{0x1234, 0x3456, 0x5678})
	assert answer == 0x3e1de
	assert selected_edge(41, 64, true) == 45
	assert selected_edge(41, 64, false) == 69
}
'

fn test_gdb_reads_aggregate_arguments_without_runtime_probes() {
	compiler := os.getenv('VGUARD_TEST_COMPILER')
	arch := $if amd64 { 'amd64' } $else $if arm64 { 'arm64' } $else { '' }
	if compiler == '' || os.user_os() != 'linux' || arch == '' {
		return
	}
	recovery_test_gdb() or { return }
	dir := temp_directory() or { panic(err) }
	defer { os.rmdir_all(dir) or {} }
	source := os.join_path(dir, 'aggregate_arguments.v')
	os.write_file(source, stopped_abi_fixture) or { panic(err) }
	for prod in [false, true] {
		path := build(BuildOptions{
			source:   source
			compiler: os.real_path(compiler)
			backend:  arch
			target:   'linux/' + arch
			prod:     prod
			args:     ['-cc', 'clang', '-gc', 'none']
		}, os.join_path(dir, 'build-${prod}'), false, trace_ssa: true) or { panic(err) }
		bundle := open_bundle(path) or { panic(err) }
		assert bundle.native_recovery.len == 0
		entries := bundle.native_prologues.filter(it.function == 'inspect_abi')
		assert entries.len == 1
		symbol := bundle.image.symbols[entries[0].symbol] or { panic('no ABI test symbol') }
		plan := bundle.recovery_plan(false) or { panic(err) }
		homes := plan.homes['inspect_abi'].filter(it.snapshot_aggregate_bytes > 0)
		assert homes.len == 4
		first := homes[0].argument_entry or { panic('no ABI argument home') }
		assert first.ready > 0 && first.ready < entries[0].end
		for offset in [0, first.ready] {
			address := symbol.address + u64(offset)
			if _ := bundle.resolve_address(address) {
				assert false, 'function prologue is outside the source map'
			}
			stop := bundle.run(ExecutionCase{}, recover_ssa: true, stop_at: address) or { panic(err) }
			snapshot := stop.stopped_ssa or { panic(stop.stopped_ssa_error) }
			assert snapshot.frame == 0 && snapshot.location.precision == 'function_prologue'
			assert snapshot.evidence == 'debugger_at_stop'
			assert snapshot.values.any(it.bits == '0x00000000000033440000000000001122' && it.argument)
			assert snapshot.values.any(it.bits == '0x000000000000567800000000000034560000000000001234'
				&& it.argument && it.storage == 'incoming_indirect_stack')
			if offset == first.ready {
				assert snapshot.values.any(it.value == homes[0].value && it.storage == 'frame_aggregate')
			}
		}
		mapped_entry := symbol.address + u64(entries[0].end)
		assert bundle.resolve_address(mapped_entry) or { panic(err) }.function == 'inspect_abi'
		body_stop := bundle.run(ExecutionCase{}, recover_ssa: true, stop_at: mapped_entry) or {
			panic(err)
		}
		body := body_stop.stopped_ssa or { panic(body_stop.stopped_ssa_error) }
		assert body.frame == 0 && body.values.any(it.bits == '0x000000000000567800000000000034560000000000001234'
			&& it.argument && it.storage == 'frame_aggregate')
		edges := bundle.native_edges.filter(it.function == 'selected_edge')
		for edge in edges {
			// Edges out of the two arms may have been merged by optimization.
			if edges.filter(it.value == edge.value).len != 2 {
				continue
			}
			owner := bundle.image.symbols[edge.symbol] or { panic('no native edge symbol') }
			stop := bundle.run(ExecutionCase{},
				recover_ssa: true
				stop_at:     owner.address + u64(edge.start)
			) or { panic(err) }
			snapshot := stop.stopped_ssa or { panic(stop.stopped_ssa_error) }
			assert snapshot.frame == 0 && snapshot.evidence == 'debugger_at_stop'
			if successor := snapshot.native_successor {
				assert successor.location.precision == 'native_edge_before_successor'
				assert successor.values.len > 0
			} else {
				assert snapshot.location.precision == 'native_edge_before_successor'
			}
		}
	}
}

fn test_retention_gaps_do_not_replace_source_locations() {
	bundle := Bundle{
		manifest:         Manifest{ options: BuildOptions{ backend: 'amd64', retain_ssa: true } }
		image:            Image{
			format:   'elf'
			sections: [Section{ index: 1, address: 0x1000, size: 0x100 }]
			symbols:  {
				'subject': Symbol{ section: 1, address: 0x1010, size: 0x30 }
			}
		}
		ranges:           [
			PlacedRange{
				section:        1
				start:          0x20
				end:            0x25
				function_start: 0x10
				location:       Location{ function: 'subject', ssa_value: 9, ssa_opcode: 'add' }
			},
		]
		native_homes:     [NativeValueHome{ function: 'subject', value: 7, snapshot_bytes: 8 }]
		native_retention: [
			NativeRetention{
				function: 'subject'
				symbol:   'subject'
				start:    8
				end:      48
				slots:    [NativeRetainedSlot{ value: 7, bytes: 2, offset: -32 }]
			},
		]
	}
	plan := bundle.recovery_plan(false) or { panic(err) }
	first := plan.region_at(0x1018) or { panic('expected a recovery-only range') }
	assert first.retained_only && first.end == 0x1020
	source := plan.region_at(0x1024) or { panic('expected the original source range') }
	assert !source.retained_only
	last := plan.region_at(0x103f) or { panic('expected the final recovery-only range') }
	assert last.retained_only && last.start == 0x1025
	assert plan.region_at(0x1040) == none
	assert bundle.match_range(1, 0x18) == none
	slots := plan.retention['subject'].slots
	readings := DebuggerValueFrame{
		retained: [
			DebuggerValue{ id: 7, bits: '0x1234' },
			DebuggerValue{ id: 7, bits: '0x11234' },
			DebuggerValue{ id: 9, bits: '0x1234' },
		]
	}
	values := read_retained_values(readings.retained, slots, 'native_ssa_retained_definition')
	assert values.len == 1
	assert values[0].value == 7 && values[0].bits == '0x1234'
	assert values[0].evidence == 'native_ssa_retained_definition'
}

fn test_linked_direct_calls_require_a_dedicated_return_instruction() {
	assert direct_call_displacement([u8(0xe8), 0xfc, 0xff, 0xff, 0xff, 0x90], 'amd64')? == -4
	assert direct_call_displacement([u8(0x04), 0, 0, 0x94, 0x1f, 0x20, 0x03, 0xd5],
		'arm64')? == 12
	assert direct_call_displacement([u8(0xfe), 0xff, 0xff, 0x97, 0x1f, 0x20, 0x03, 0xd5],
		'arm64')? == -12
	assert direct_call_displacement([u8(0xe8), 0xfc, 0xff, 0xff, 0xff, 0xc3], 'amd64') == none
	assert direct_call_displacement([u8(0x04), 0, 0, 0x14, 0x1f, 0x20, 0x03, 0xd5],
		'arm64') == none
}

fn test_linked_indirect_calls_require_a_store_of_the_actual_call_register() {
	x86 := [u8(0x4c), 0x89, 0x55, 0xe8, 0x41, 0xff, 0xd2, 0x90]
	assert matches_indirect_call(x86, 'amd64', -24)
	assert !matches_indirect_call(x86, 'amd64', -32)
	assert matches_indirect_call([u8(0x4c), 0x89, 0x95, 0xf8, 0xfe, 0xff, 0xff, 0x41, 0xff, 0xd2,
		0x90], 'amd64', -264)
	assert !matches_indirect_call([u8(0x4c), 0x89, 0x5d, 0xe8, 0x41, 0xff, 0xd2, 0x90],
		'amd64', -24)
	arm := [u8(0xb0), 0x83, 0x1e, 0xf8, 0x00, 0x02, 0x3f, 0xd6, 0x1f, 0x20, 0x03, 0xd5]
	assert matches_indirect_call(arm, 'arm64', -24)
	assert !matches_indirect_call(arm, 'arm64', -32)
	assert !matches_indirect_call([u8(0xb0), 0x83, 0x1e, 0xf8, 0x20, 0x02, 0x3f, 0xd6, 0x1f, 0x20,
		0x03, 0xd5], 'arm64', -24)
}

const retained_frame_fixture = 'module main

@[noinline]
fn factor(value u64) u64 {
	return value * 7 + 3
}

@[noinline]
fn recursive(value u64, depth int) u64 {
	intermediate := factor(value)
	xored := intermediate ^ 11
	if depth > 0 {
		return recursive(value + 100, depth - 1) + xored
	}
	return factor(xored) + 5
}

@[noinline]
fn revisit(value u64, warm bool) u64 {
	if warm {
		return factor(value)
	}
	return factor(value + 1000) + 5
}

fn main() {
	assert recursive(5, 2) == 10801
	assert revisit(1, true) == 10
	assert revisit(2, false) == 7022
}
'

fn test_gdb_retains_values_in_unmapped_and_recursive_frames() {
	compiler := os.getenv('VGUARD_TEST_COMPILER')
	arch := $if amd64 { 'amd64' } $else $if arm64 { 'arm64' } $else { '' }
	if compiler == '' || os.user_os() != 'linux' || arch == '' {
		return
	}
	gdb := recovery_test_gdb() or { return }
	dir := temp_directory() or { panic(err) }
	defer { os.rmdir_all(dir) or {} }
	source := os.join_path(dir, 'retention.v')
	os.write_file(source, retained_frame_fixture) or { panic(err) }
	for prod in [false, true] {
		built := build(BuildOptions{
			source:     source
			compiler:   os.real_path(compiler)
			backend:    arch
			target:     'linux/' + arch
			prod:       prod
			retain_ssa: true
			args:       ['-cc', 'clang', '-gc', 'none']
		}, os.join_path(dir, 'build-${prod}'), false) or { panic(err) }
		bundle := open_bundle(built) or { panic(err) }
		plan := bundle.recovery_plan(true) or { panic(err) }
		assert bundle.native_recovery.len == 0
		assert 'recursive' in plan.retention
		calls := bundle.ranges.filter(it.location.function == 'recursive'
			&& it.location.ssa_opcode == 'call')
		assert calls.len == 3
		first := calls[0]
		last := calls[2]
		section := bundle.image.section(last.section) or { panic(err) }
		assert last.call_return > 0
		// This run breaks after the actual return without sampling the callee.
		resume := section.address + last.start + u64(last.call_return)
		assert plan.returns.sites[hex_address(resume)].function == 'factor'
		return_report := bundle.run(ExecutionCase{}, recover_ssa: true, stop_at: resume) or {
			panic(err)
		}
		assert return_report.kind == 'stopped' && return_report.address == hex_address(resume)
		from_callee := return_report.returned_ssa or { panic('missing returned frame') }
		assert from_callee.function == 'factor'
		assert from_callee.evidence == 'native_ssa_retained_after_return'
		assert from_callee.values.any(it.argument && it.bits == '0x595')
		caller := return_report.stopped_ssa or { panic(return_report.stopped_ssa_error) }
		assert caller.frame == 0 && caller.location.function == 'recursive'
		assert caller.retained_values.any(it.value == first.location.ssa_value && it.bits == '0x59e')
		assert caller.values.any(it.value == last.location.ssa_value && it.bits == '0x2716'
			&& it.storage == 'result_register')
		nop := if arch == 'amd64' { u64(1) } else { u64(4) }
		past_return := bundle.run(ExecutionCase{}, recover_ssa: true, stop_at: resume + nop) or {
			panic(err)
		}
		assert past_return.kind == 'stopped' && past_return.returned_ssa == none
		address := section.address + last.end
		gap := plan.region_at(address) or { panic('missing recovery gap after leaf call') }
		assert gap.retained_only
		disassembly := capture(Command{
			executable: gdb
			args:       ['--nx', '--batch', '-iex', 'set auto-load off', '-ex',
				'python print(" ".join(hex(i["addr"]) for i in gdb.selected_inferior().architecture().disassemble(${address}, ${gap.end - 1})))',
				bundle.artifact]
		}) or { panic(err) }
		points := disassembly.stdout.trim_space().fields()
		assert points.len >= 2, disassembly.stderr
		for point in points {
			pc := parse_address(point) or { panic(err) }
			if _ := bundle.resolve_address(pc) {
				assert false, 'retention must not add a source range'
			}
			report := bundle.run(ExecutionCase{}, stack: true, recover_ssa: true, stop_at: pc) or {
				panic(err)
			}
			snapshot := report.stopped_ssa or { panic(report.stopped_ssa_error) }
			assert snapshot.frame == 0
			assert snapshot.location.precision == 'native_retained_frame'
			assert snapshot.values.any(it.value == last.location.ssa_value && it.bits == '0x2716'
				&& it.evidence == 'native_ssa_completed_definition')
			assert snapshot.retained_values.any(it.value == first.location.ssa_value && it.bits == '0x59e')
			callers := report.stopped_frames.filter(it.location.function == 'recursive')
			assert callers.len >= 2
			assert callers.any(it.retained_values.any(it.value == first.location.ssa_value && it.bits == '0x2e2'))
			assert callers.any(it.retained_values.any(it.value == first.location.ssa_value && it.bits == '0x26'))
		}
		ordinary := bundle.run(ExecutionCase{},
			recover_ssa: true
			stop_at:     section.address + last.start
		) or { panic(err) }
		body := ordinary.stopped_ssa or { panic(ordinary.stopped_ssa_error) }
		assert body.frame == 0 && body.location.ssa_value == last.location.ssa_value
		assert body.values.all(it.value != first.location.ssa_value)
		assert body.retained_values.any(it.value == first.location.ssa_value && it.bits == '0x59e')
		returns := bundle.ranges.filter(it.location.function == 'recursive'
			&& it.location.ssa_opcode == 'ret' && it.start > last.start)
		assert returns.len > 0
		returned := returns[0]
		restore := section.address + returned.start + u64(returned.recovery_prefix)
		instructions := capture(Command{
			executable: gdb
			args:       ['--nx', '--batch', '-ex',
				'python print(hex(gdb.selected_inferior().architecture().disassemble(${restore}, ${section.address + returned.end - 1})[-1]["addr"]))',
				bundle.artifact]
		}) or { panic(err) }
		ret := parse_address(instructions.stdout.trim_space()) or { panic(instructions.stderr) }
		assert ret > restore
		at_return := bundle.run(ExecutionCase{}, recover_ssa: true, stop_at: ret) or { panic(err) }
		assert at_return.kind == 'stopped' && at_return.address == hex_address(ret)
		epilogue := at_return.stopped_ssa or { panic(at_return.stopped_ssa_error) }
		assert epilogue.frame == 0
		epilogue_evidence := if returned.retired_fp > 0 {
			'native_ssa_retained_after_teardown'
		} else {
			'native_ssa_retained_before_teardown'
		}
		assert epilogue.retained_values.any(it.value == first.location.ssa_value && it.bits == '0x59e'
			&& it.evidence == epilogue_evidence)
		warm := bundle.ranges.filter(it.location.function == 'revisit' && it.location.ssa_opcode == 'call')
		assert warm.len == 2
		cold := warm[1]
		cold_section := bundle.image.section(cold.section) or { panic(err) }
		stop := bundle.run(ExecutionCase{},
			recover_ssa: true
			stop_at:     cold_section.address + cold.end
		) or {
			panic(err)
		}
		snapshot := stop.stopped_ssa or { panic(stop.stopped_ssa_error) }
		assert snapshot.retained_values.any(it.argument && it.bits == '0x2')
		assert snapshot.retained_values.all(it.value != warm[0].location.ssa_value)
	}
}

fn test_gdb_retains_large_frames_and_full_aggregate_payloads() {
	compiler := os.getenv('VGUARD_TEST_COMPILER')
	arch := $if amd64 { 'amd64' } $else $if arm64 { 'arm64' } $else { '' }
	if compiler == '' || os.user_os() != 'linux' || arch == '' {
		return
	}
	recovery_test_gdb() or { return }
	dir := temp_directory() or { panic(err) }
	defer { os.rmdir_all(dir) or {} }
	source := os.join_path(dir, 'wide_retention.v')
	mut code := 'module main
struct Payload {
	x u64
	y u64
	z u64
}
@[noinline]
fn bump(x u64) u64 {
	return x + 3
}
@[noinline]
fn read_payload(source &Payload) Payload {
	return unsafe { *source }
}
@[noinline]
fn retain_many(first u64, payload Payload) u64 {
	v0 := first
'
	for n in 1 .. 601 {
		code += '\tv${n} := bump(v${n - 1})\n'
	}
	code += '\treturn v600 + payload.x + payload.y + payload.z
}
fn main() {
	payload := Payload{0x11, 0x22, 0x33}
	assert retain_many(5, read_payload(&payload)) == 1907
}
'
	os.write_file(source, code) or { panic(err) }
	for prod in [false, true] {
		built := build(BuildOptions{
			source:     source
			compiler:   os.real_path(compiler)
			backend:    arch
			target:     'linux/' + arch
			prod:       prod
			retain_ssa: true
			args:       ['-cc', 'clang', '-gc', 'none']
		}, os.join_path(dir, 'build-${prod}'), false) or { panic(err) }
		bundle := open_bundle(built) or { panic(err) }
		plain := bundle.run(ExecutionCase{}) or { panic(err) }
		assert plain.kind == 'exited' && plain.outcome.exit_code == 0, plain.outcome.stderr
		calls := bundle.ranges.filter(it.location.function == 'retain_many'
			&& it.location.ssa_opcode == 'call')
		assert calls.len == 600
		last := calls.last().location.ssa_value
		returned := bundle.ranges.filter(it.location.function == 'retain_many'
			&& it.retired_fp > 0).first()
		section := bundle.image.section(returned.section) or { panic(err) }
		report := bundle.run(ExecutionCase{},
			recover_ssa: true
			stop_at:     section.address + returned.start + u64(returned.retired_fp)
		) or { panic(err) }
		snapshot := report.stopped_ssa or { panic(report.stopped_ssa_error) }
		assert snapshot.frame == 0
		assert snapshot.retained_values.len >= 600 && !snapshot.retained_truncated
		assert snapshot.retained_values.any(it.value == last && it.bits == '0x70d'
			&& it.evidence == 'native_ssa_retained_after_teardown')
		expected := '0x000000000000003300000000000000220000000000000011'
		assert snapshot.retained_values.any(it.argument && it.bytes == 24 && it.bits == expected)
		copy := bundle.ranges.filter(it.location.function == 'read_payload' && it.retired_fp > 0).first()
		copy_section := bundle.image.section(copy.section) or { panic(err) }
		loaded := bundle.run(ExecutionCase{},
			recover_ssa: true
			stop_at:     copy_section.address + copy.start + u64(copy.retired_fp)
		) or { panic(err) }
		copied := loaded.stopped_ssa or { panic(loaded.stopped_ssa_error) }
		assert copied.frame == 0
		assert copied.retained_values.any(!it.argument && it.bytes == 24 && it.bits == expected)
		plan := bundle.recovery_plan(false) or { panic(err) }
		resume := plan.returns.sites.keys().filter(plan.returns.sites[it].function == 'read_payload')
		assert resume.len == 1
		resume_pc := parse_address(resume[0]) or { panic(err) }
		after_return := bundle.run(ExecutionCase{}, recover_ssa: true, stop_at: resume_pc) or {
			panic(err)
		}
		assert after_return.kind == 'stopped' && after_return.address == resume[0]
		returned_frame := after_return.returned_ssa or { panic('missing returned aggregate frame') }
		assert returned_frame.function == 'read_payload'
		assert returned_frame.values.any(!it.argument && it.bytes == 24 && it.bits == expected)
	}
}

const indirect_return_fixture = 'module main

#flag @DIR/helper.o
fn C.getchar() int
fn C.fixture_callback() fn (u64) u64

@[noinline]
fn alpha(value u64) u64 {
	return value * 7 + 3
}

@[noinline]
fn beta(value u64) u64 {
	return value * 11 + 7
}

@[noinline]
fn apply_callback(callback fn (u64) u64, value u64) u64 {
	return callback(value) + 1
}

fn main() {
	choice := C.getchar()
	if choice == 97 {
		assert apply_callback(alpha, 9) == 67
	} else if choice == 98 {
		assert apply_callback(beta, 9) == 107
	} else {
		assert apply_callback(C.fixture_callback(), 9) == 123
	}
}
'

fn test_gdb_recovers_the_callee_at_a_reused_indirect_return_site() {
	compiler := os.getenv('VGUARD_TEST_COMPILER')
	arch := $if amd64 { 'amd64' } $else $if arm64 { 'arm64' } $else { '' }
	if compiler == '' || os.user_os() != 'linux' || arch == '' {
		return
	}
	recovery_test_gdb() or { return }
	dir := temp_directory() or { panic(err) }
	defer { os.rmdir_all(dir) or {} }
	source := os.join_path(dir, 'indirect.v')
	os.write_file(source, indirect_return_fixture) or { panic(err) }
	helper_source := os.join_path(dir, 'helper.c')
	os.write_file(helper_source, '#include <stdint.h>
static uint64_t outside(uint64_t value) { return 13 * value + 5; }
uint64_t (*fixture_callback(void))(uint64_t) { return outside; }
') or { panic(err) }
	helper := capture(Command{
		executable: executable('clang') or { panic(err) }
		args:       ['-fPIC', '-c', helper_source, '-o', os.join_path(dir, 'helper.o')]
	}) or { panic(err) }
	assert helper.exit_code == 0, helper.stderr
	for prod in [false, true] {
		built := build(BuildOptions{
			source:     source
			compiler:   os.real_path(compiler)
			backend:    arch
			target:     'linux/' + arch
			prod:       prod
			retain_ssa: true
			args:       ['-cc', 'clang', '-gc', 'none']
		}, os.join_path(dir, 'build-${prod}'), false) or { panic(err) }
		bundle := open_bundle(built) or { panic(err) }
		plan := bundle.recovery_plan(false) or { panic(err) }
		calls := bundle.ranges.filter(it.location.function == 'apply_callback' && it.call_target_slot < 0)
		assert calls.len == 1
		call := calls[0]
		section := bundle.image.section(call.section) or { panic(err) }
		pc := section.address + call.start + u64(call.call_return)
		assert plan.returns.sites[hex_address(pc)].target_slot == call.call_target_slot
		for i, input in ['a', 'b', 'x'] {
			scenario := ExecutionCase{ stdin: input }
			report := bundle.run(scenario, recover_ssa: true, stop_at: pc) or { panic(err) }
			assert report.kind == 'stopped' && report.address == hex_address(pc)
			caller := report.stopped_ssa or { panic(report.stopped_ssa_error) }
			assert caller.values.any(it.value == call.location.ssa_value
				&& it.bits == ['0x42', '0x6a', '0x7a'][i])
			if i == 2 {
				assert report.returned_ssa == none
				continue
			}
			returned := report.returned_ssa or { panic('no retained values from the indirect callee') }
			assert returned.indirect && returned.function == ['alpha', 'beta'][i]
			assert returned.values.any(it.argument && it.bits == '0x9')
		}
	}
}
