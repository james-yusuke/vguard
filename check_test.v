module main

import json2
import os

fn test_check_profiles_select_compatible_builds_and_reports() {
	crash := check_profile('crash', 'linux', 'amd64') or { panic(err) }
	assert crash.backend == 'c' && crash.run_switches == ['--stack']
	ssa := check_profile('ssa', 'linux', 'arm64') or { panic(err) }
	assert ssa.backend == 'arm64' && ssa.retain_ssa
	assert ssa.run_switches == ['--recover-ssa', '--dataflow', '--machine', '--stack']
	memory := check_profile('memory', 'macos', 'arm64') or { panic(err) }
	assert memory.backend == 'c' && memory.memory && memory.run_switches.len == 0
	hang := check_profile('hang', 'linux', 'amd64') or { panic(err) }
	assert hang.backend == 'c' && hang.trace_hangs && hang.run_switches == ['--hangs']
	trace := check_profile('trace', 'macos', 'arm64') or { panic(err) }
	assert trace.backend == 'arm64' && trace.trace_runtime && trace.run_switches == ['--runtime-ssa']
	for mode in ['ssa', 'memory', 'hang', 'trace', 'unknown'] {
		check_profile(mode, 'windows', 'amd64') or { continue }
		assert false, 'expected unsupported mode ${mode}'
	}
}

fn test_check_does_not_read_program_flags_as_vguard_options() {
	args := ['main.v', '--mode', 'ssa', '--at', '0x400000', '--', '--json', 'two words']
	end := check_option_end(args)
	opts := parse_options('check', args[1..end]) or { panic(err) }
	assert opts.values['--mode'] == 'ssa' && opts.values['--at'] == '0x400000'
	assert !opts.switches['--json'] && args[end + 1..] == ['--json', 'two words']
	legacy := parse_options('run', ['--at', '0x400000']) or { return }
	assert false, 'run must still require --recover-ssa with --at, got ${legacy}'
}

fn test_check_builds_and_executes_with_inline_arguments_and_existing_case_inputs() {
	compiler := os.getenv('VGUARD_TEST_COMPILER')
	if compiler == '' || os.user_os() !in ['linux', 'macos'] {
		return
	}
	debugger := if os.user_os() == 'linux' { 'gdb' } else { 'lldb' }
	executable(debugger) or { return }
	dir := temp_directory() or { panic(err) }
	defer { os.rmdir_all(dir) or {} }
	source := os.join_path(dir, 'arguments.v')
	os.write_file(source, 'module main
import os
fn main() {
	if os.args[1..] != ["--json", "two words"] || os.getenv("VGUARD_CHECK_CASE") != "present" {
		exit(17)
	}
	println(os.get_line())
}
') or { panic(err) }
	case_path := os.join_path(dir, 'case.json')
	os.write_file(case_path, json2.encode(ExecutionCase{
		argv:  ['case-default']
		stdin: 'stdin from case\n'
		env:   {
			'VGUARD_CHECK_CASE': 'present'
		}
	})) or { panic(err) }
	out := os.join_path(dir, 'build')
	code := cli(['check', source, '--v', compiler, '--out', out, '--case', case_path, '--json',
		'--v-arg', '-gc', '--v-arg', 'none', '--', '--json', 'two words']) or { panic(err) }
	assert code == 0
	bundle := open_bundle(os.join_path(out, 'build.json')) or { panic(err) }
	assert bundle.manifest.options.backend == 'c'
}
