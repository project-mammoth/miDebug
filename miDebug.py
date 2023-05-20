#!/usr/bin/env python


from mido import Message
from mido import MidiFile
from mido import MidiTrack
import r2pipe
from music21 import scale
from music21 import pitch

import argparse
from datetime import datetime
import json
import os
import platform
import sys

WIN_TEST_BIN = r'C:\Windows\System32\calc.exe'
LINUX_TEST_BIN = r'/bin/ls'


def parse_instruction(instruction):
    parts = instruction.split()
    parts.extend([None, None])
    return parts[:3]

def generate_midi(
        pid=None, binary=None, midi_file=None, num=9999999999, trace_file=None,
        note_length=1000, note_base=64, combine_notes=False, scale_name='MajorScale'):

    scale_obj = getattr(scale, scale_name, None)
    if scale_obj:
        scale_obj = scale_obj()
    else:
        print('Unknown scale {0:s}'.format(scale_name))
        sys.exit(1)

    trace_data, full_trace_data, opcodes = trace(binary, pid, num, trace_file=trace_file)
    if trace_file:
        with open(trace_file, 'w') as trace_fh:
            for line in trace_data:
                trace_fh.write(line + '\n')

    with open('trace_full.txt', 'w') as trace_fh:
        for line in full_trace_data:
            trace_fh.write(line + '\n')

    notes = {}
    min_pitch = pitch.Pitch(args.note_base)
    max_pitch = pitch.Pitch(args.note_base + 2 * len(opcodes))
    for opcode, pitch_obj in zip(
            opcodes, scale_obj.getPitches(minPitch=min_pitch, maxPitch=max_pitch)):
        notes[opcode] = pitch_obj.midi

    if midi_file:
        mid = MidiFile()
        track = MidiTrack()
        mid.tracks.append(track)
        repeat_note = 1
        last_note = None
        for opcode in trace_data:
            note = notes[opcode]
            if note == last_note:
                repeat_note += 1
            else:
                total_note_length = repeat_note * note_length
                track.append(Message('note_on', note=note, velocity=64, time=note_length))
                track.append(Message('note_off', note=note, time=total_note_length))
                repeat_note = 1

            last_note = note

        mid.save(midi_file)



#@generator
def trace(binary, pid, num, trace_file=None):
    count = 0
    trace_data = []
    full_trace_data = []
    opcodes = set()
    opcodes_list = []
    print('Opening {0:s}'.format(binary))
    r2 = r2pipe.open(binary)
    r2.cmd('ood')
    if breakpoint:
        # set breakpoint
        r2.cmd('dc')

    start_time = datetime.now()
    while count <= num:
        # json dump for a single instruction looks like this:
        #{'offset': 140723621712048,
        # 'val': 120,
        # 'esil': '120,rsp,-=,63,$o,of,:=,63,$s,sf,:=,$z,zf,:=,$p,pf,:=,64,$b,cf,:=',
        # 'refptr': False,
        # 'fcn_addr': 0,
        # 'fcn_last': 0,
        # 'size': 4,
        # 'opcode': 'sub rsp, 0x78',
        # 'disasm': 'sub rsp, 0x78',
        # 'bytes': '4883ec78',
        # 'family': 'cpu',
        # 'type': 'sub',
        # 'reloc': False,
        # 'type_num': 18,
        # 'type2_num': 0,
        # 'flags': ['rip']}
        r2output = r2.cmd('pdj 1')
        if not r2output:
            print('r2output is None')
            continue

        try:
            instruction = json.loads(r2output)[0]
        except json.decoder.JSONDecodeError as exception:
            print('Problem decoding json: {0!s}'.format(exception))
            continue

        opcode = instruction['opcode']
        # TODO: Log these fields so we can do something more interesting with
        # the other instruction data.
        mnemonic, _, _ = parse_instruction(opcode)
        trace_data.append(mnemonic)
        full_trace_data.append(opcode)
        if not mnemonic in opcodes:
            opcodes_list.append(mnemonic)
            opcodes.add(mnemonic)
        r2.cmd('ds')
        count += 1
        if count % 10000 == 0:
            now = datetime.now()
            elapsed_time = now - start_time
            # TODO fix type mismatch / math error
            instructions_per_second = count / elapsed_time.seconds
            print('Instructions: {0:d}, Elapsed time: {1!s}, instructions/second: {2!s}'.format(
                count, elapsed_time, instructions_per_second))

    print('Traced {0:d} instructions'.format(len(trace_data)))
    r2.quit()

    return (trace_data, full_trace_data, opcodes_list)



if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument(
            '-c', '--combine_notes', action="store_true",
            help='Combine repeating notes into a single note.')
    parser.add_argument(
            '-l', '--note_length', type=int, default=10,
            help='The length of the generated notes')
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
            '-N', '--note_base', type=int, default=24, help='First note to start midi from')
    args = parser.parse_args()

    if args.list_scales:
        for name in scale.__all__:
            if 'Scale' in name and not 'Abstract' in name and not 'Exception' in name:
                print(name)
        sys.exit(0)

    if sum([bool(args.pid), bool(args.binary), bool(args.test_binary)]) != 1:
        print('Exactly one of --pid or --binary or --test_binary should be specified')
        sys.exit(1)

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
    if args.binary:
        binary = args.binary

    generate_midi(
            pid=args.pid, binary=binary, midi_file=args.midi_file,
            num=args.num_instructions, trace_file=args.trace_file, note_length=args.note_length,
            note_base=args.note_base, combine_notes=args.combine_notes, scale_name=args.scale)