#@category Flutter
import json
from ghidra.program.model.symbol import SourceType
f=askFile('Select exported symbols JSON','Import')
data=json.load(open(f.getAbsolutePath()))
for r in data['functions']:
 try:
  a=currentProgram.getImageBase().add(r['rva'])
  if not currentProgram.getMemory().contains(a):continue
  disassemble(a)
  fn=getFunctionAt(a) or createFunction(a,'dart_%x'%r['rva'])
  if fn:
   fn.setName('dart_%x_'%r['rva']+''.join(x if x.isalnum() else '_' for x in r['name']),SourceType.USER_DEFINED)
   fn.setComment(r['name']+'\n'+r['pseudo'])
 except Exception as e:print(str(e))
