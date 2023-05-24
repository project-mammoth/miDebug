#!/usr/bin/env python
#
# See https://github.com/project-mammoth/miDebug for details
#
# radare hints
# pd - show dissassembly
# db <addr> - set breakpoint at addr
# dr - show registers
# dr esp - show esp register
# ds 1 - step 1 instruction
# dc - continue execution
# is~main - show info on symbol "main"
# ood - open in debug mode
# Show symbols:
#   fs symbols - to select only symbol flagspace
#   f - show flagspace (now symbols)


from mido import Message
from mido import MidiFile
from mido import MidiTrack
import mido
import r2pipe
from music21 import scale
from music21 import pitch

import argparse
from datetime import datetime
import json
import os
import platform
import pprint
import sys

# How long of a nop sled to detect
NOPSLED_LEN = 4
WIN_TEST_BIN = r'C:\Windows\System32\calc.exe'
LINUX_TEST_BIN = r'/bin/ls'
MAP_MODES = [
    ['ascending', 'Ascending based on order of encounter during a trace.'],
    ['alphabetical', 'Ascending based on alphabetical order of instructions'],
    ['descending', 'Descending based on order of encounter.'],
    ['frequency', 'Ascending based on frequency seen during execution.']
]


def generate_midi(
        opcode_trace, instruction_trace, opcodes, midi_file=None,
        trace_file=None, note_length=50, note_space=10, note_base=64,
        combine_notes=False, scale_name='MajorScale'):
    """
    Writes a midi file based on opcodes seen during execution.

    This currently maps into the specified scale, ascending based on the order
    the instructions were seen during execution.  Repeated instructions are
    combined into longer notes (e.g. three repeated instructions gives a note
    of 3x the base note length).

    Some other possible options for future implementations:
    * Alternate newly seen instructions above and below the base note instead
      of ascending only.
    * Alphabetical order
    * Order of frequency seen during execution
    """

    scale_obj = getattr(scale, scale_name, None)
    if scale_obj:
        scale_obj = scale_obj()
    else:
        print('Unknown scale {0:s}'.format(scale_name))
        sys.exit(1)

    notes = {}
    min_pitch = pitch.Pitch(args.note_base)
    max_pitch = pitch.Pitch(args.note_base + 2 * len(opcodes))

    # Map opcodes to notes in the specified scale
    for opcode, pitch_obj in zip(
            opcodes, scale_obj.getPitches(minPitch=min_pitch, maxPitch=max_pitch)):
        notes[opcode] = pitch_obj.midi

    if midi_file:
        print(
            f'Writing MIDI file with {len(opcode_trace)} notes to {midi_file}.')
        mid = MidiFile()
        track = MidiTrack()
        mid.tracks.append(track)
        repeat_note = 1
        last_note = None
        for opcode in opcode_trace:
            note = notes[opcode]
            if note == last_note:
                repeat_note += 1
            else:
                ticks = int(mido.second2tick(
                        note_length / 1000, mid.ticks_per_beat,
                        mido.bpm2tempo(120)))
                ticks_space = int(mido.second2tick(
                        note_space / 1000, mid.ticks_per_beat,
                        mido.bpm2tempo(120)))

                # If repeating, add time for repeat and time between notes,
                # which is the same as a note length.
                if repeat_note > 1:
                  total_ticks = (repeat_note * ticks) + (repeat_note * ticks_space)
                else:
                  total_ticks = ticks

                track.append(Message(
                        'note_on', note=note, velocity=64, time=ticks_space))
                track.append(Message('note_off', note=note, time=total_ticks))
                repeat_note = 1

            last_note = note

        mid.save(midi_file)


def parse_instruction(instruction):
    """Parse disassembled instruction string.

    Returns first three parameters, which are the instruction and any other
    arguments.  If there less than three parameters they will be padded out
    with `None`.
    """
    parts = instruction.split()
    parts.extend([None, None])
    return parts[:3]


def trace(binary, pid, num, shellcode_canary=None, breakpoint_symbol=None):
    """
    Traces a given binaries execution and returns the disassembled output.

    Args:
        binary(str): The binary to execute and trace.
        pid(int): The PID of the program to trace.
        num(int): The number of instructions to execute and trace.
        shellcode_canary(str): See --shellcode_canary for details.
        breakpoint_symbol(str): The symbol name to set a breakpoint on and to
                start tracing from.

    Returns:
        (opcode_trace(list[str]): Just the opcodes of what was executed in order.
         instruction_trace(list[str]): The full instruction and arguments of
                what was executed in order.
         opcodes_seen(list[str]): The unique set of opcodes seen during this
                execution.
         opcodes_count(dict): instructions and the counts.
        )
    """
    count = 0
    opcode_trace = []
    instruction_trace = []
    opcodes_seen = []
    opcodes_count = {}
    print(f'Opening {binary if binary else pid} for execution tracing.')

    if pid:
      #r2 = r2pipe.open()
      r2 = r2pipe.open(binary)
      # "attach and select pid"
      r2.cmd(f'dpa {pid}')
    else:
      r2 = r2pipe.open(binary)
      # "open in debug mode"
      r2.cmd('ood')

    if breakpoint_symbol:
      address = None
      symbols = r2.cmdj('fj')
      for symbol in symbols:
        if symbol.get('name', None) == breakpoint_symbol:
          address = symbol['offset']
          print(f'Found breakpoint symbol at offset {address}, setting breakpoint.')
      if not address:
        print(f'Could not find address for symbol {breakpoint_symbol}.')
        print('Make sure the symbol is the format as radare2 would represent it')
      else:
        # Add breakpoint
        r2.cmd(f'db {address}')
        # Continue execution
        r2.cmd('dc')
        # print(r2.cmd('px @esp - 20'))

    start_time = datetime.now()
    print(f'Will trace execution for {num} instructions...')
    while count < num:
        # Example structure of an instruction dict/object
        #  {'bytes': '483d00f0ffff',
        #  'disasm': 'cmp rax, 0xfffffffffffff000',
        #  'esil': '18446744073709547520,rax,==,$z,zf,:=,64,$b,cf,:=,$p,pf,:=,63,$s,sf,:=,18446744073709547520,0x8000000000000000,-,!,63,$o,^,of,:=,3,$b,af,:=',
        #  'family': 'cpu',
        #  'fcn_addr': 0,
        #  'fcn_last': 0,
        #  'flags': ['rcx', 'rip'],
        #  'offset': 140618358500513,
        #  'opcode': 'cmp rax, 0xfffffffffffff000',
        #  'ptr': 18446744073709547520,
        #  'refptr': 0,
        #  'reloc': False,
        #  'size': 6,
        #  'type': 'cmp',
        #  'type2_num': 0,
        #  'type_num': 15,
        #  'val': 18446744073709547520}

        # "Dissassemble 1 instruction from current execution point"
        instruction = r2.cmdj('pdej 1')[0]
        try:
          opcode = instruction['opcode']
        except KeyError as e:
          print(
              f'Error: Instruction {instruction} at count {count} has no '
              f'opcode: {e}')
          print('Register list:')
          print(r2.cmd('dr'))
          break

        mnemonic, _, _ = parse_instruction(opcode)
        opcode_trace.append(mnemonic)
        instruction_trace.append(opcode)
        opcodes_count[mnemonic] = opcodes_count.get(mnemonic, 0) + 1
        if not mnemonic in opcodes_seen:
            opcodes_seen.append(mnemonic)
        if shellcode_canary and opcode == shellcode_canary:
          print(f'Found shellcode canary at instruction/note offset: {count+1}')
        if opcode_trace[-NOPSLED_LEN:] == ['nop' for x in range(NOPSLED_LEN)]:
          print(
              f'Found {NOPSLED_LEN} bytes of NOP sled at instruction/note '
              f'offset: {count+1}')

        # "Step in"
        r2.cmd('ds')
        count += 1
        if count % 10000 == 0:
            now = datetime.now()
            elapsed_time = now - start_time
            # TODO fix type mismatch / math error
            instructions_per_second = count / elapsed_time.seconds
            print('Instructions: {0:d}, Elapsed time: {1!s}, '
                  'instructions/second: {2!s}'.format(
                      count, elapsed_time, instructions_per_second))

    print(f'Traced {len(opcode_trace)} instructions')
    print(f'Saw {len(opcodes_seen)} unique opcodes')
    r2.quit()

    return (opcode_trace, instruction_trace, opcodes_seen, opcodes_count)


def write_tracefile(instruction_trace, trace_file):
    """Writes list of instructions to a file."""
    with open(trace_file, 'w') as trace_fh:
        for line in instruction_trace:
            trace_fh.write(line + '\n')



if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument(
            '-B', '--breakpoint_symbol',
            help='A symbol name to set a break point on and to start tracing '
            'from.')
    parser.add_argument(
            '-c', '--combine_notes', action="store_true",
            help='Combine repeating notes into a single note.')
    parser.add_argument(
            '-l', '--note_length', type=int, default=20,
            help='The length of the generated notes in milliseconds '
            '(default: 20)')
    parser.add_argument(
            '-S', '--note_space', type=int, default=10,
            help='The length of the space between notes in milliseconds '
            '(default: 10)')
    parser.add_argument(
            '-L', '--list_scales', action='store_true',
            help='List the possible scales notes can be mapped into')
    parser.add_argument('-p', '--pid', type=int, default=0, help='PID of process to trace')
    parser.add_argument('-b', '--binary', help='Name of process to trace')
    parser.add_argument('-f', '--midi_file', help='Name of output midi file')
    parser.add_argument(
            '-s', '--scale', default='MajorScale',
            help='Which scale to map notes into.  Default is "MajorScale" and see '
            '--list_scales for others')
    parser.add_argument(
            '-t', '--test_binary', action='store_true', help='Run with test binary (calc.exe)')
    parser.add_argument('-T', '--trace_file', help='Output Trace data into file')
    parser.add_argument(
            '-n', '--num_instructions', type=int, default=1000,
            help='The number of instructions we want to trace')
    parser.add_argument(
            '-N', '--note_base', type=int, default=48,
            help='First note to start midi from. (default: 48, middle C is 60)')
    parser.add_argument(
            '-m', '--map_mode', default='ascending',
            help='How instructions are mapped to notes. Default is "ascending" '
            'based on the order the instructions were encountered.  Use '
            '--map_mode list to see all map modes.')
    parser.add_argument(
            '-C', '--shellcode_canary', default='int 0x80',
            help='String of disassembled instruction to print location of '
            'during execution. Must match radare2 intel disassembly format. '
            '(default: "int 0x80")')

    args = parser.parse_args()
    # int 0x80

    if args.list_scales:
        for name in scale.__all__:
            if 'Scale' in name and not 'Abstract' in name and not 'Exception' in name:
                print(name)
        sys.exit(0)

    map_modes = [m[0] for m in MAP_MODES]
    map_mode = None
    if args.map_mode and args.map_mode.lower() not in map_modes:
      print('Instruction to notes map modes:')
      for mode, description in MAP_MODES:
        print(f'Mode {mode}: {description}')
      sys.exit(1)
    map_mode = args.map_mode.lower()

    #  if sum([bool(args.pid), bool(args.binary), bool(args.test_binary)]) != 1:
        #  print('Exactly one of --pid or --binary or --test_binary should be specified')
        #  sys.exit(1)

    if args.midi_file and os.path.exists(args.midi_file):
        print('Output MIDI file {0:s} already exists.  Exiting now.'.format(args.midi_file))
        sys.exit(1)

    if args.test_binary:
        if platform.system() == 'Linux':
            binary = LINUX_TEST_BIN
        elif platform.system() == 'Windows':
            binary = WIN_TEST_BIN
        else:
            print(f'No binary for f{platform.system()}')
            sys.exit(1)
        print(f'Using test binary {binary}')
    binary = None
    if args.binary:
        binary = args.binary

    print('#' * 58)
    print("_.~\"~._.~\"~._   <(''<)   miDebug   (> '')>   _.~\"~._.~\"~._")
    print('#' * 58)
    opcode_trace, instruction_trace, opcodes, opcodes_count = trace(
            binary=binary, pid=args.pid, num=args.num_instructions,
            shellcode_canary=args.shellcode_canary,
            breakpoint_symbol=args.breakpoint_symbol)

    if map_mode == 'alphabetical':
        opcodes = sort(opcodes)
    elif map_mode == 'descending':
        opcodes = reverse(opcodes)
    elif map_mode == 'frequency':
        print('Using opcode frequency to map to notes:')
        pprint.pprint(opcodes_count)
        opcodes = sorted(
                opcodes_count.items(), key=lambda x: x[1], reverse=True)
        opcodes = [x[0] for x in opcodes]

    if args.trace_file:
        write_tracefile(instruction_trace, args.trace_file)

    generate_midi(
            opcode_trace, instruction_trace, opcodes, midi_file=args.midi_file,
            trace_file=args.trace_file, note_length=args.note_length,
            note_space=args.note_space, note_base=args.note_base,
            combine_notes=args.combine_notes, scale_name=args.scale)
            
