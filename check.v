module main

import os
import strconv

const check_usage = 'Usage: vguard check <file-or-directory> [--mode <mode>] [-- <program arguments>]

  crash   Diagnose a crash with a source location and stack trace (default).
  ssa     Inspect native SSA values at a crash or --at address (Linux).
  memory  Check a C build with AddressSanitizer and UndefinedBehaviorSanitizer.
  hang    Diagnose a deadlock or loop at the time limit (Linux and macOS).
  trace   Observe native SSA values, branches and memory dependencies.

  --v <compiler>   Use this patched V compiler. Defaults to VGUARD_V, then v-vguard or v on PATH.
  --case <file>    Read inputs and environment from a case file. Arguments after -- take precedence.
  --out <dir>      Save the build in this new directory. Defaults to a unique temporary directory.
  --timeout-ms <n> Override the case time limit.
  --at <address>   Stop at a linked instruction address in ssa mode.
  --json           Report as JSON. The build manifest path goes to stderr.
  --prod           Build with optimization. Repeat --v-arg <arg> for compiler arguments.
'

struct CheckProfile {
	backend       string = 'c'
	memory        bool
	retain_ssa    bool
	trace_runtime bool
	trace_hangs   bool
	run_switches  []string
}

fn check_profile(mode string, host string, arch string) !CheckProfile {
	if arch !in ['amd64', 'arm64'] || host !in ['linux', 'macos', 'windows'] {
		return error('check requires an AMD64 or ARM64 host running Linux, macOS, or Windows')
	}
	match mode {
		'crash' {
			return CheckProfile{ run_switches: ['--stack'] }
		}
		'ssa' {
			if host != 'linux' {
				return error('check --mode ssa requires Linux AMD64 or ARM64')
			}
			return CheckProfile{
				backend:      arch
				retain_ssa:   true
				run_switches: ['--recover-ssa', '--dataflow', '--machine', '--stack']
			}
		}
		'memory' {
			if host != 'linux' && !(host == 'macos' && arch == 'arm64') {
				return error('check --mode memory requires Linux AMD64, Linux ARM64, or macOS ARM64')
			}
			return CheckProfile{ memory: true }
		}
		'hang' {
			if host !in ['linux', 'macos'] {
				return error('check --mode hang requires Linux or macOS')
			}
			return CheckProfile{ trace_hangs: true, run_switches: ['--hangs'] }
		}
		'trace' {
			if host != 'linux' && !(host == 'macos' && arch == 'arm64') {
				return error('check --mode trace requires Linux AMD64, Linux ARM64, or macOS ARM64')
			}
			return CheckProfile{
				backend:       arch
				trace_runtime: true
				run_switches:  ['--runtime-ssa']
			}
		}
		else {
			return error('unknown check mode ${mode}. Choose crash, ssa, memory, hang, or trace')
		}
	}
}

fn check_option_end(args []string) int {
	index := args.index('--')
	return if index >= 0 { index } else { args.len }
}

fn check_compiler(opts Arguments) !string {
	if '--v' in opts.values {
		return executable(opts.require('--v')!)
	}
	configured := os.getenv('VGUARD_V')
	if configured != '' {
		return executable(configured) or { return error('VGUARD_V: ${err.msg()}') }
	}
	if found := executable('v-vguard') {
		return found
	}
	return executable('v') or { error('patched V compiler not found. Use --v or set VGUARD_V') }
}

fn check_cli(args []string) !int {
	end := check_option_end(args)
	if end == 0 || args[0] in ['-h', '--help'] || (end == 2 && args[1] in ['-h', '--help']) {
		print(check_usage)
		return 0
	}
	opts := parse_options('check', args[1..end])!
	mode := opts.values['--mode'] or { 'crash' }
	arch := $if amd64 { 'amd64' } $else $if arm64 { 'arm64' } $else { '' }
	host := os.user_os()
	profile := check_profile(mode, host, arch)!
	if '--at' in opts.values {
		if !profile.retain_ssa {
			return error('check --at requires --mode ssa')
		}
		parse_address(opts.require('--at')!)!
	}
	mut scenario := load_case(opts.values['--case'])!
	if end < args.len {
		program_args := args[end + 1..]
		if program_args.any(it.contains('\x00')) {
			return error('arguments cannot contain NUL')
		}
		scenario = ExecutionCase{ ...scenario, argv: program_args }
	}
	if '--timeout-ms' in opts.values {
		limit := strconv.atoi(opts.require('--timeout-ms')!) or {
			return error('--timeout-ms expects a positive integer')
		}
		if limit <= 0 {
			return error('--timeout-ms expects a positive integer')
		}
		scenario = ExecutionCase{ ...scenario, timeout_ms: limit }
	}
	options := BuildOptions{
		source:        os.real_path(args[0])
		compiler:      check_compiler(opts)!
		backend:       profile.backend
		target:        '${host}/${arch}'
		args:          opts.v_args
		prod:          opts.switches['--prod']
		memory:        profile.memory
		retain_ssa:    profile.retain_ssa
		trace_runtime: profile.trace_runtime
		trace_hangs:   profile.trace_hangs
	}
	work := if '--out' in opts.values { '' } else { temp_directory()! }
	out := if work != '' {
		os.join_path(work, 'build')
	} else {
		os.abs_path(opts.require('--out')!)
	}
	manifest := build(options, out, false) or {
		if work != '' && !os.is_dir(out) {
			os.rmdir(work) or {}
		}
		return err
	}
	eprintln('VGuard build manifest: ${manifest}')
	mut switches := opts.switches.clone()
	for switch in profile.run_switches {
		switches[switch] = true
	}
	return run_cli(open_bundle(manifest)!, scenario, Arguments{ ...opts, switches: switches })
}
