# miDebug
Generate MIDI output from program execution traces

# About
Generates MIDI music based on the x86 instructions run by a computer process
during execution.  It can attach to an existing process to generate notes
starting from that point in the execution. It maps each instruction type to a
different note in a selected scale and each time that instruction is run during
execution it will generate the corresponding note.

We (Project Mammoth) used this to generate a "MIDI Trace" for a process running
that had a simple software vulnerability that we exploited in order to capture
the "sound" of the shellcode and put that into a song called Debugged that you
can [listen to here](TODO).

# Install
Install radare2 [from here](https://rada.re/n/radare2.html)


```
pip install pipenv
mkdir midebug && cd midebug && pipenv shell
pip install -r requirements.txt
```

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

# Notes
* Here's a good way to generate a list of all x86 instructions from the [ref.x86asm.net/](http://ref.x86asm.net/) reference site.
```
curl http://ref.x86asm.net/x86reference.xml | grep '<mnem>'| sed -e 's/^.*<mnem>\(.*\)<\/mnem>.*$/\1/'  | sort | uniq > all_instructions.txt
```
* This is experimental software!
* Uses [radare2-pipe](https://github.com/radareorg/radare2-r2pipe) debugging interface.
* Good [radare2 command reference](https://github.com/radareorg/radare2/blob/master/doc/intro.md)

# FAQ
* How does it sound?
 * Kinda like this!
