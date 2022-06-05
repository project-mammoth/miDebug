# miDebug
Generate MIDI output from program execution traces

# Usage
```
$ ./miDebug.py -h
usage: miDebug.py [-h] [-c] [-l NOTE_LENGTH] [-L] [-p PID] [-b BINARY] [-f MIDI_FILE] [-s SCALE] [-t] [-T TRACE_FILE] [-n NUM_INSTRUCTIONS] [-N NOTE_BASE]

optional arguments:
  -h, --help            show this help message and exit
  -c, --combine_notes   Combine repeating notes into a single note.
  -l NOTE_LENGTH, --note_length NOTE_LENGTH
                        The length of the generated notes
  -L, --list_scales     List the possible scales notes can be mapped into
  -p PID, --pid PID     PID of process to trace
  -b BINARY, --binary BINARY
                        Name of process to trace
  -f MIDI_FILE, --midi_file MIDI_FILE
                        Name of output midi file
  -s SCALE, --scale SCALE
                        Which scale to map notes into. Default is "MajorScale" and see --list_scales for others
  -t, --test_binary     Run with test binary (calc.exe)
  -T TRACE_FILE, --trace_file TRACE_FILE
                        Output Trace data into file
  -n NUM_INSTRUCTIONS, --num_instructions NUM_INSTRUCTIONS
                        The number of instructions we want to trace
  -N NOTE_BASE, --note_base NOTE_BASE
                        First note to start midi from
```
