# Using miDebug with example vulnerable code
**WARNING**: This code is intentionally vulnerable in a trivial to exploit way so
don't ever run this outside of testing exploitation!!
```
$ sudo apt-get install gcc-multilib
$ gcc -fno-stack-protector -z execstack -m32 vulnerable.c -o vuln
$ python3 ./miDebug.py -b ./vuln -T trace.vuln.txt -n 1000000 -f trace.vuln.mid --breakpoint_symbol sym.copybuf
```
