$ErrorActionPreference = 'Stop'
py -3 -m src.asm
py -3 -m unittest discover -s tests -v
