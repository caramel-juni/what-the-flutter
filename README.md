# Flutter RE Workspace

Python 3.10+, Android USB Frida server matching host Frida, authorised test applications only.

```sh
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python workspace.py --db app.sqlite import --binary libapp.so --jadart ./jadart --blutter ./blutter
python workspace.py --db app.sqlite tui
python workspace.py --db app.sqlite export symbols.json
```

Verify the recovered addresses against the exact loaded ELF and its disassembly before tracing. Import assumes RVAs; `--bias` adds a signed constant to both sources, only appropriate if both share the same address convention. File offsets require ELF segment translation externally. The stored SHA256 prevents mixing local binaries, not mismatched device binaries. The parser supports Jadart `method(...) { // 0x..., N bytes` and Blutter `// ** addr: 0x..., size: ...` headers; other formats require adaptation. Blocks are split at the next recognised header, so trailing class text may appear. Inspect import counts. Metadata files without recognised headers are stored as raw text.

Enter a running process name or PID in the target field, F4 attaches, F2 traces the selected function, F3 removes its hook, F5 refreshes hit counts and observed edges, F6 detaches. No argument decoding or function invocation. Edges reflect nesting of hooked functions, not a complete call graph; async and unwinding may distort edges. Counts persist across sessions. Search is capped at 5000 results; metadata preview at 20000 characters per file. Zero hits means not observed, not necessarily unexecuted. Export JSON and run ghidra_import.py in Ghidra Script Manager after importing the same ELF. The importer adds comments, not replacement decompiler output. Use a copy of your Ghidra project.

This is an initial implementation, not validated against real device or actual Jadart/Blutter output. 
