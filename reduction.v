module main

import json2
import os

struct LineReduction[T] {
	lines    []T
	attempts int
	complete bool
}

struct ReductionReport {
	version                       int    = 1
	evidence                      string = 'matching_successful_output'
	file                          string
	original_lines                int
	reduced_lines                 int
	attempts                      int
	single_line_deletions_checked bool
}

fn reduce_lines[T](original []T, budget int, accepts fn ([]T) !bool) !LineReduction[T] {
	mut lines := original.clone()
	mut groups := 2
	mut attempts := 0
	for lines.len > 0 {
		chunk := (lines.len + groups - 1) / groups
		mut changed := false
		for start := 0; start < lines.len; start += chunk {
			end := if start + chunk < lines.len { start + chunk } else { lines.len }
			if attempts >= budget {
				return LineReduction[T]{
					lines:    lines
					attempts: attempts
				}
			}
			mut candidate := lines[..start].clone()
			candidate << lines[end..]
			attempts++
			if accepts(candidate)! {
				lines = candidate
				groups = if groups > 2 { groups - 1 } else { 2 }
				changed = true
				break
			}
		}
		if changed {
			continue
		}
		if chunk == 1 {
			break
		}
		groups = if groups * 2 > lines.len { lines.len } else { groups * 2 }
	}
	return LineReduction[T]{
		lines:    lines
		attempts: attempts
		complete: true
	}
}

struct ReductionLine {
	file int
	text string
}

struct ReductionEntry {
	path      string
	directory bool
}

struct ReductionInput {
	snapshot    string
	name        string
	project     bool
	entries     []ReductionEntry
	line_counts []int
	lines       []ReductionLine
}

fn supports_reduction(path string) bool {
	return os.is_dir(path) || (os.is_file(path) && os.file_ext(path) == '.v')
}

struct ReductionProjectWalk {
	prefix   string
	excluded []string
mut:
	entries []ReductionEntry
	problem ?IError
}

fn (mut walk ReductionProjectWalk) visit(path string, entry os.WalkDirEntry) os.WalkDirAction {
	if err := entry.err {
		walk.problem = err
		return .stop
	}
	if path.len <= walk.prefix.len {
		return .proceed
	}
	if entry.name == '.git' || path in walk.excluded
		|| (entry.is_dir && is_vguard_build_directory(path)) {
		return .skip_dir
	}
	if entry.typ !in [.regular, .directory] {
		walk.problem = error('minimize requires regular project files and directories: ${path}')
		return .stop
	}
	walk.entries << ReductionEntry{
		path:      path[walk.prefix.len..]
		directory: entry.is_dir
	}
	return .proceed
}

fn reduction_project_entries(root string, bundles []Bundle) ![]ReductionEntry {
	mut walk := ReductionProjectWalk{
		prefix:   root.trim_right(os.path_separator) + os.path_separator
		excluded: bundles.map(os.real_path(os.dir(it.artifact)))
	}
	os.walk_dir(root, walk.visit)!
	if err := walk.problem {
		return err
	}
	return walk.entries
}

fn snapshot_reduction_input(bundles []Bundle, snapshot string) !ReductionInput {
	source := os.real_path(bundles[0].manifest.options.source)
	project := os.is_dir(source)
	root := if project { source } else { os.dir(source) }
	name := if project { 'project' } else { os.file_name(bundles[0].manifest.options.source) }
	entries := if project {
		reduction_project_entries(root, bundles)!
	} else {
		[ReductionEntry{ path: name }]
	}
	os.mkdir(snapshot)!
	mut lines := []ReductionLine{}
	mut counts := []int{len: entries.len}
	for index, entry in entries {
		path := os.join_path(snapshot, entry.path)
		if entry.directory {
			os.mkdir(path)!
			continue
		}
		original := if project { os.join_path(root, entry.path) } else { source }
		os.cp(original, path, fail_if_exists: true)!
		if os.file_ext(entry.path) == '.v' {
			file_lines := os.read_file(path)!.split_into_lines()
			counts[index] = file_lines.len
			for line in file_lines {
				lines << ReductionLine{ file: index, text: line }
			}
		}
	}
	return ReductionInput{
		snapshot:    snapshot
		name:        name
		project:     project
		entries:     entries
		line_counts: counts
		lines:       lines
	}
}

fn (input ReductionInput) stage(directory string, lines []ReductionLine) !string {
	source := os.join_path(directory, input.name)
	if input.project {
		os.mkdir(source)!
	}
	root := if input.project { source } else { directory }
	mut bodies := [][]string{len: input.entries.len}
	for line in lines {
		bodies[line.file] << line.text
	}
	for index, entry in input.entries {
		path := os.join_path(root, entry.path)
		if entry.directory {
			os.mkdir(path)!
		} else if input.line_counts[index] == bodies[index].len {
			os.cp(os.join_path(input.snapshot, entry.path), path, fail_if_exists: true)!
		} else if bodies[index].len != 0 || !input.project {
			body := if bodies[index].len > 0 { bodies[index].join('\n') + '\n' } else { '' }
			os.write_file(path, body)!
		}
	}
	return source
}

fn (input ReductionInput) try_candidate(lines []ReductionLine, check fn (string, string, int) !bool) !bool {
	work := temp_directory()!
	defer { os.rmdir_all(work) or {} }
	source := input.stage(work, lines)!
	builds := os.join_path(work, 'builds')
	os.mkdir(builds)!
	return check(source, builds, 1)
}

fn minimize_source(bundles []Bundle, out string, attempts int, evidence string, description string, check fn (string, string, int) !bool) !string {
	work := temp_directory()!
	defer { os.rmdir_all(work) or {} }
	input := snapshot_reduction_input(bundles, os.join_path(work, 'inputs'))!
	if !input.try_candidate(input.lines, check)! {
		return error('the ${description} did not reproduce from a staged copy of the source')
	}
	reduced := reduce_lines(input.lines, attempts, fn [input, check] (candidate []ReductionLine) !bool {
		return input.try_candidate(candidate, check)
	})!
	os.mkdir(out)!
	mut saved := false
	defer {
		if !saved {
			os.rmdir_all(out) or {}
		}
	}
	path := input.stage(out, reduced.lines)!
	if !check(path, work, 2)! {
		return error('the final reduction did not reproduce the ${description} twice')
	}
	os.write_file(os.join_path(out, 'reduction.json'), json2.encode(ReductionReport{
		evidence:                      evidence
		file:                          input.name
		original_lines:                input.lines.len
		reduced_lines:                 reduced.lines.len
		attempts:                      reduced.attempts
		single_line_deletions_checked: reduced.complete
	}, prettify: true) + '\n')!
	saved = true
	return path
}

fn check_reduction(source string, work string, builds []BuildOptions, expected []Outcome, scenario ExecutionCase, repeats int, include_exits bool) !bool {
	for index, options in builds {
		manifest := build(BuildOptions{ ...options, source: source }, os.join_path(work, 'build-${index}'), false) or {
			return false
		}
		bundle := open_bundle(manifest) or { return false }
		for _ in 0 .. repeats {
			outcome := run_for_comparison(bundle, scenario) or { return false }
			if outcome.status != 'exited' || (!include_exits && outcome.exit_code != 0) {
				return error('source reduction stopped after a candidate reported ${outcome.status} (${outcome.exit_code})')
			}
			if !same_outcome(expected[index], outcome) {
				return false
			}
		}
	}
	return true
}

fn minimize_output_difference(target Bundle, reference Bundle, scenario ExecutionCase, out string, attempts int, mode ExitComparisonOptions) !string {
	if attempts <= 0 {
		return error('--attempts must be positive')
	}
	if os.exists(out) {
		return error('minimize requires a new output directory')
	}
	if scenario.harness != '' {
		return error('minimize requires standalone builds')
	}
	options := target.manifest.options
	reference_options := reference.manifest.options
	if !same_recorded_source(target.manifest, reference.manifest)
		|| !supports_reduction(options.source) {
		return error('minimize requires two builds of the same recorded V file or project')
	}
	mut expected := []Outcome{}
	for bundle in [target, reference] {
		if bundle.manifest.options.memory || bundle.manifest.options.trace_hangs || bundle.image.relocatable
			|| !bundle.image.runnable {
			return error('minimize requires standalone runnable builds without sanitizer instrumentation')
		}
		validate_comparison_inputs(bundle)!
		observation := observe_regression_build(bundle, scenario, mode)
		if observation.reason != '' {
			required := if mode.include_exits {
				'repeatable executions'
			} else {
				'two repeatable successful executions'
			}
			return error('minimize requires ${required}: ${observation.reason}')
		}
		expected << observation.outcome
	}
	if same_outcome(expected[0], expected[1]) {
		return error(if mode.include_exits {
			'the two builds have identical output and exit codes'
		} else {
			'the two builds have identical output'
		})
	}
	builds := [options, reference_options]
	evidence := if mode.include_exits {
		'matching_output_and_exit_status'
	} else {
		'matching_successful_output'
	}
	return minimize_source([target, reference], out, attempts, evidence, 'output difference', fn [builds, expected, scenario, mode] (candidate string, work string, repeats int) !bool {
		return check_reduction(candidate, work, builds, expected, scenario, repeats, mode.include_exits)
	})
}

struct FailureObservation {
	status    string
	exit_code int
	message   string
	function  string
	file      string
	opcode    string
	statement string
	column    int
}

fn observe_v_panic(bundle Bundle, scenario ExecutionCase) !FailureObservation {
	outcome := run_for_comparison(bundle, scenario)!
	if outcome.status != 'exited' || outcome.exit_code != 1 {
		return error('the run did not report a V panic exit')
	}
	for stream in [outcome.stderr, outcome.stdout] {
		mut framed := false
		for line in stream.split_into_lines() {
			if line.starts_with('V panic: ') && line.len > 'V panic: '.len {
				return FailureObservation{ status: outcome.status, exit_code: outcome.exit_code, message: line.all_after('V panic: ') }
			}
			if line.starts_with('===') && line.trim('= ') == 'V panic' {
				framed = true
			}
			if framed && line.trim_space().starts_with('message: ') {
				return FailureObservation{ status: outcome.status, exit_code: outcome.exit_code, message: line.trim_space().all_after('message: ') }
			}
		}
	}
	return error('the run did not report a V panic message')
}

fn check_observed_reduction(source string, work string, options BuildOptions, expected FailureObservation, scenario ExecutionCase, repeats int, observe fn (Bundle, ExecutionCase) !FailureObservation) !bool {
	manifest := build(BuildOptions{ ...options, source: source }, os.join_path(work, 'build'), false) or {
		return false
	}
	bundle := open_bundle(manifest) or { return false }
	for _ in 0 .. repeats {
		observed := observe(bundle, scenario) or { return false }
		if observed != expected {
			return false
		}
	}
	return true
}

fn minimize_v_panic(bundle Bundle, scenario ExecutionCase, out string, attempts int) !string {
	options := bundle.manifest.options
	if attempts <= 0 || os.exists(out) {
		return error('minimize --panic requires a positive attempt budget and a new output directory')
	}
	if scenario.harness != '' || options.memory || options.trace_hangs || options.trace_runtime
		|| !bundle.image.runnable || bundle.image.relocatable || bundle.image.format == 'wasm'
		|| !supports_reduction(options.source) {
		return error('minimize --panic requires a standalone executable built from a V file or project')
	}
	validate_comparison_inputs(bundle)!
	expected := observe_v_panic(bundle, scenario)!
	if observe_v_panic(bundle, scenario)! != expected {
		return error('the original V panic was not repeatable')
	}
	return minimize_source([bundle], out, attempts, 'matching_v_panic_message_and_exit_status',
		'V panic', fn [options, expected, scenario] (candidate string, work string, repeats int) !bool {
			return check_observed_reduction(candidate, work, options, expected, scenario, repeats,
				observe_v_panic)
		})
}

fn reduction_location(source string, file string) !string {
	root := os.real_path(source)
	path := os.real_path(file)
	if os.is_dir(root) {
		prefix := root.trim_right(os.path_separator) + os.path_separator
		if path.starts_with(prefix) && os.file_ext(path) == '.v' {
			return path[prefix.len..]
		}
	} else if path == root {
		return os.file_name(source)
	}
	return error('the arithmetic trap did not originate in the source input')
}

fn observe_wasm_arithmetic(bundle Bundle, scenario ExecutionCase) !FailureObservation {
	outcome := run_for_comparison(bundle, scenario)!
	lines := outcome.stderr.trim_space().split_into_lines()
	if lines.len == 0 {
		return error('Wasmtime did not report an arithmetic trap')
	}
	cause := wasm_cause_line(lines.last())
	if cause !in ['wasm trap: integer divide by zero', 'wasm trap: integer overflow'] {
		return error('Wasmtime did not report a supported integer arithmetic trap')
	}
	report := bundle.wasm_diagnosis(outcome)
	location := report.location or { return error('the arithmetic trap has no V source mapping') }
	if report.kind != 'crash' || location.precision == 'caller_frame'
		|| location.ssa_opcode !in ['sdiv', 'udiv', 'srem', 'urem'] {
		return error('the arithmetic trap did not originate at a mapped integer operation')
	}
	file := reduction_location(bundle.manifest.options.source, location.file)!
	source := os.read_lines(location.file)!
	if location.line < 1 || location.line > source.len {
		return error('the arithmetic trap source line is unavailable')
	}
	return FailureObservation{
		status:    outcome.status
		exit_code: outcome.exit_code
		message:   cause
		function:  location.function
		file:      file
		opcode:    location.ssa_opcode
		statement: source[location.line - 1].trim_space()
		column:    location.column
	}
}

fn minimize_wasm_arithmetic(bundle Bundle, scenario ExecutionCase, out string, attempts int) !string {
	options := bundle.manifest.options
	if attempts <= 0 || os.exists(out) {
		return error('minimize --arithmetic-trap requires a positive attempt budget and a new output directory')
	}
	if scenario.harness != '' || options.memory || options.trace_hangs || options.trace_runtime
		|| !bundle.image.runnable || bundle.image.relocatable || bundle.image.format != 'wasm'
		|| !supports_reduction(options.source) {
		return error('minimize --arithmetic-trap requires a standalone Wasm build of a V file or project')
	}
	validate_comparison_inputs(bundle)!
	expected := observe_wasm_arithmetic(bundle, scenario)!
	if observe_wasm_arithmetic(bundle, scenario)! != expected {
		return error('the original arithmetic trap was not repeatable')
	}
	return minimize_source([bundle], out, attempts, 'matching_wasmtime_integer_trap_and_ssa_source',
		'arithmetic trap', fn [options, expected, scenario] (candidate string, work string, repeats int) !bool {
			return check_observed_reduction(candidate, work, options, expected, scenario, repeats,
				observe_wasm_arithmetic)
		})
}
