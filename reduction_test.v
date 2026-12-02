module main

import json2
import os

fn test_reduction_project_stages_files_and_shares_one_attempt_budget() {
	dir := temp_directory() or { panic(err) }
	defer { os.rmdir_all(dir) or {} }
	source := os.join_path(dir, 'original')
	for subdir in ['module', 'assets', 'build', '.git'] {
		os.mkdir_all(os.join_path(source, subdir)) or { panic(err) }
	}
	files := {
		'a.v':             'keep first\nremove this\n'
		'module/b.v':      'keep second\nremove this too\n'
		'module/spare.v':  'remove this file\n'
		'assets/data.bin': 'example\x00payload'
		'v.mod':           'Module { name: "fixture" }\n'
		'build/program':   'artifact'
		'.git/config':     'metadata'
	}
	for path, content in files {
		os.write_file(os.join_path(source, path), content) or { panic(err) }
	}
	bundle := Bundle{
		manifest: Manifest{ options: BuildOptions{ source: source } }
		artifact: os.join_path(source, 'build', 'program')
	}
	check := fn (candidate string, _ string, _ int) !bool {
		first := os.join_path(candidate, 'a.v')
		second := os.join_path(candidate, 'module', 'b.v')
		return os.is_file(first) && os.read_file(first)!.contains('keep first')
			&& os.is_file(second) && os.read_file(second)!.contains('keep second')
	}
	out := os.join_path(dir, 'reduced')
	project := minimize_source([bundle], out, 24, 'matching_successful_output', 'output', check) or {
		panic(err)
	}
	assert project == os.join_path(out, 'project')
	assert (os.read_file(os.join_path(project, 'a.v')) or { panic(err) }) == 'keep first\n'
	assert (os.read_file(os.join_path(project, 'module', 'b.v')) or { panic(err) }) == 'keep second\n'
	assert !os.exists(os.join_path(project, 'module', 'spare.v'))
	assert !os.exists(os.join_path(project, 'build'))
	assert !os.exists(os.join_path(project, '.git'))
	for path in ['assets/data.bin', 'v.mod'] {
		assert (os.read_file(os.join_path(project, path)) or { panic(err) }) == files[path]
	}
	for path, content in files {
		assert (os.read_file(os.join_path(source, path)) or { panic(err) }) == content
	}
	report := read_test_reduction_report(out)
	assert report.version == 1 && report.file == 'project'
	assert report.original_lines == 5 && report.reduced_lines == 2
	assert report.single_line_deletions_checked
	limited := os.join_path(dir, 'limited')
	minimize_source([bundle], limited, 1, 'matching_successful_output', 'output', check) or {
		panic(err)
	}
	limited_report := read_test_reduction_report(limited)
	assert limited_report.attempts == 1
	assert !limited_report.single_line_deletions_checked
}

fn read_test_reduction_report(out string) ReductionReport {
	data := os.read_file(os.join_path(out, 'reduction.json')) or { panic(err) }
	return json2.decode[ReductionReport](data) or { panic(err) }
}

fn test_project_source_fingerprint_detects_edits_and_accepts_legacy_manifests() {
	dir := temp_directory() or { panic(err) }
	defer { os.rmdir_all(dir) or {} }
	source := os.join_path(dir, 'source')
	out := os.join_path(source, 'build')
	os.mkdir_all(out) or { panic(err) }
	path := os.join_path(source, 'main.v')
	os.write_file(path, 'fn main() {}\n') or { panic(err) }
	options := BuildOptions{ source: source }
	recorded := Manifest{
		options:       options
		source_sha256: source_digest(source, out) or { panic(err) }
	}
	legacy := Manifest{ options: options, source_sha256: digest([]u8{}) }
	assert recorded.source_sha256 != legacy.source_sha256
	os.write_file(os.join_path(out, 'program.tmp.c'), 'generated') or { panic(err) }
	assert recorded.source_matches(out) or { panic(err) }
	for file in ['build.json', 'program.vgmap.json'] {
		os.write_file(os.join_path(out, file), '{}\n') or { panic(err) }
	}
	assert recorded.source_matches(os.join_path(dir, 'other_build')) or { panic(err) }
	os.write_file(path, 'fn main() { println(1) }\n') or { panic(err) }
	assert !(recorded.source_matches(out) or { panic(err) })
	assert legacy.source_matches(out) or { panic(err) }
	assert same_recorded_source(recorded, legacy)
}

fn test_c_project_reduction_preserves_output_and_panic_with_an_embedded_asset() {
	compiler := os.getenv('VGUARD_TEST_COMPILER')
	arch := $if amd64 { 'amd64' } $else $if arm64 { 'arm64' } $else { '' }
	if compiler == '' || os.user_os() !in ['linux', 'macos'] || arch == '' {
		return
	}
	dir := temp_directory() or { panic(err) }
	defer { os.rmdir_all(dir) or {} }
	source := os.join_path(dir, 'source')
	os.mkdir_all(os.join_path(source, 'assets')) or { panic(err) }
	base := 'Module { name: "fixture" }\n'
	os.write_file(os.join_path(source, 'v.mod'), base) or { panic(err) }
	os.write_file(os.join_path(source, 'assets', 'message.txt'), 'embedded message') or {
		panic(err)
	}
	os.write_file(os.join_path(source, 'main.v'), 'module main

fn main() {
	// removable main comment
	\$if reduction_panic ? {
		panic(message())
	} \$else {
		println(message())
	}
}
') or { panic(err) }
	os.write_file(os.join_path(source, 'message.v'), "module main

fn message() string {
	// removable message comment
	asset := \$embed_file('assets/message.txt').to_string()
	\$if reduction_variant ? {
		return 'variant: ' + asset
	} \$else {
		return asset
	}
}
") or { panic(err) }
	args := ['-cc', 'clang', '-gc', 'none']
	options := BuildOptions{
		source:   os.real_path(source)
		compiler: os.real_path(compiler)
		backend:  'c'
		target:   os.user_os() + '/' + arch
		args:     args
	}
	baseline := build(options, os.join_path(source, 'build'), false) or { panic(err) }
	variant := build(BuildOptions{ ...options, args: [...args, '-d', 'reduction_variant'] },
		os.join_path(dir, 'variant'), false) or { panic(err) }
	target := open_bundle(variant) or { panic(err) }
	reference := open_bundle(baseline) or { panic(err) }
	out := os.join_path(dir, 'output')
	project := minimize_output_difference(target, reference, ExecutionCase{}, out, 64) or {
		panic(err)
	}
	for file in ['main.v', 'message.v'] {
		assert !(os.read_file(os.join_path(project, file)) or { panic(err) }).contains('removable')
	}
	assert (os.read_file(os.join_path(project, 'assets', 'message.txt')) or { panic(err) }) == 'embedded message'
	assert (os.read_file(os.join_path(project, 'v.mod')) or { panic(err) }) == base
	assert !os.exists(os.join_path(project, 'build'))
	assert read_test_reduction_report(out).evidence == 'matching_successful_output'

	panic_build := build(BuildOptions{ ...options, args: [...args, '-d', 'reduction_panic'] },
		os.join_path(dir, 'panic'), false) or { panic(err) }
	panic_bundle := open_bundle(panic_build) or { panic(err) }
	panic_out := os.join_path(dir, 'reduced_panic')
	panic_project := minimize_v_panic(panic_bundle, ExecutionCase{}, panic_out, 48) or {
		panic(err)
	}
	assert os.is_file(os.join_path(panic_project, 'message.v'))
	panic_report := read_test_reduction_report(panic_out)
	assert panic_report.evidence == 'matching_v_panic_message_and_exit_status'
	assert panic_report.reduced_lines < panic_report.original_lines
}

fn test_wasm_project_reduction_keeps_the_trap_in_its_original_file() {
	compiler := os.getenv('VGUARD_TEST_COMPILER')
	if compiler == '' {
		return
	}
	executable('wasmtime') or { return }
	dir := temp_directory() or { panic(err) }
	defer { os.rmdir_all(dir) or {} }
	source := os.join_path(dir, 'source')
	os.mkdir(source) or { panic(err) }
	os.write_file(os.join_path(source, 'main.v'), "module main

fn main() {
	println('removable')
	println(quotient(20, 0))
}
") or { panic(err) }
	os.write_file(os.join_path(source, 'arithmetic.v'), 'module main

@[noinline]
fn quotient(dividend i64, divisor i64) i64 {
	// removable
	return dividend / divisor
}
') or { panic(err) }
	options := BuildOptions{
		source:   os.real_path(source)
		compiler: os.real_path(compiler)
		backend:  'wasm'
		target:   'wasm32_emscripten/wasm32'
	}
	original := build(options, os.join_path(dir, 'build'), false) or { panic(err) }
	bundle := open_bundle(original) or { panic(err) }
	observed := observe_wasm_arithmetic(bundle, ExecutionCase{}) or { panic(err) }
	assert observed.file == 'arithmetic.v' && observed.opcode == 'sdiv'
	out := os.join_path(dir, 'reduced')
	project := minimize_wasm_arithmetic(bundle, ExecutionCase{}, out, 32) or { panic(err) }
	for file in ['main.v', 'arithmetic.v'] {
		assert !(os.read_file(os.join_path(project, file)) or { panic(err) }).contains('removable')
	}
	assert read_test_reduction_report(out).evidence == 'matching_wasmtime_integer_trap_and_ssa_source'
	assert (reduction_location(project, os.join_path(project, 'arithmetic.v')) or { panic(err) }) == observed.file
	assert (reduction_location(project, os.join_path(project, 'main.v')) or { panic(err) }) != observed.file
}
