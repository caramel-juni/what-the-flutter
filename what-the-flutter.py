import argparse, sqlite3, re, json, hashlib, pathlib, time, threading
from collections import defaultdict
P=pathlib.Path
SCHEMA='''CREATE TABLE IF NOT EXISTS functions(rva INTEGER PRIMARY KEY,name TEXT,size INTEGER,source TEXT,pseudo TEXT,assembly TEXT); CREATE TABLE IF NOT EXISTS objects(path TEXT PRIMARY KEY,content TEXT); CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,session TEXT,ts REAL,tid INTEGER,rva INTEGER,phase TEXT,parent INTEGER); CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT);'''
def db(path):
 c=sqlite3.connect(path,check_same_thread=False); c.row_factory=sqlite3.Row;c.executescript(SCHEMA);return c

def ingest(c, jadart, blutter, bias):
 counts=defaultdict(int)
 for root,kind in [(jadart,'pseudo'),(blutter,'assembly')]:
  if not root:continue
  for p in P(root).rglob('*'):
   if not p.is_file() or p.suffix.lower() not in ('.dart','.txt','.asm','.s'):continue
   s=p.read_text(errors='replace'); lines=s.splitlines(); cls=''; hits=[]
   for i,line in enumerate(lines):
    m=re.match(r'\s*class\s+([\w$]+)',line)
    if m:cls=m[1]
    if kind=='pseudo':
     m=re.search(r'([^\s(]+)\([^)]*\).*?//\s*(0x[0-9a-fA-F]+),\s*(\d+)\s*bytes',line)
     if m:hits.append((i,int(m[2],16)+bias,(cls+'.' if cls else '')+m[1],int(m[3])))
    else:
     m=re.search(r'^\s*//\s*(?:0x)?([0-9a-fA-F]{5,})\s*[: ]\s*(?:\[?([\w.$<>:/ -]+)\]?)',line)
     # Blutter commonly emits method header followed by // ** addr: 0x..., size: ...
     a=re.search(r'\*\*\s*addr:\s*0x([0-9a-fA-F]+),\s*size:\s*(0x[0-9a-fA-F]+|\d+)',line)
     if a:
      name=lines[i-1].strip().rstrip('{').strip() if i else p.stem
      hits.append((max(0,i-1),int(a[1],16)+bias,name,int(a[2],0)))
   for j,(i,rva,name,size) in enumerate(hits):
    if rva<0:continue
    body='\n'.join(lines[i:hits[j+1][0] if j+1<len(hits) else len(lines)])
    c.execute('INSERT OR IGNORE INTO functions VALUES(?,?,?,?,?,?)',(rva,name,size,str(p),'',''))
    c.execute(f'UPDATE functions SET {kind}=? WHERE rva=?',(body,rva))
    if kind=='pseudo':c.execute('UPDATE functions SET name=?,size=?,source=? WHERE rva=?',(name,size,str(p),rva))
    counts[kind]+=1
   if kind=='assembly' and not hits:c.execute('INSERT OR REPLACE INTO objects VALUES(?,?)',(str(p),s));counts['metadata']+=1
 c.commit();return dict(counts)

def export(c,path):
 P(path).write_text(json.dumps({'module':'libapp.so','functions':[dict(r) | {'offset':hex(r['rva']),'pseudocode':r['pseudo']} for r in c.execute('SELECT * FROM functions ORDER BY rva')]},indent=2))

AGENT='''rpc.exports = { hook(rva) { const m=Process.getModuleByName('libapp.so'); const a=m.base.add(rva); const range=Process.findRangeByAddress(a); if(!range || !range.protection.includes('x') || a.compare(m.base.add(m.size))>=0) throw Error('Not executable module address'); if(hooks[rva]) return; hooks[rva]=Interceptor.attach(a,{onEnter(){const t=this.threadId; const s=stacks[t]||(stacks[t]=[]); this.parent=s.length?s[s.length-1]:null; s.push(rva); send({rva,tid:t,phase:'enter',parent:this.parent});},onLeave(){const t=this.threadId; const s=stacks[t]||[]; if(s[s.length-1]===rva)s.pop(); else s.length=0; send({rva,tid:t,phase:'leave',parent:this.parent});}}); }, unhook(rva){if(hooks[rva]){hooks[rva].detach();delete hooks[rva];}} }; const hooks={},stacks={};'''

def tui(c):
 from textual.app import App,ComposeResult
 from textual.widgets import Header,Footer,Input,DataTable,TabbedContent,TabPane,RichLog,Static
 from textual.containers import Horizontal,Vertical
 from rich.text import Text
 class whattheflutter(App):
  CSS='DataTable { width: 42%; } TabbedContent { width: 58%; } RichLog { height: 1fr; } #status { height: 2; }'
  BINDINGS=[('f2','hook','Trace'),('f3','unhook','Untrace'),('f4','attach','Attach'),('f5','refresh','Refresh'),('f6','detach','Detach')]
  def compose(self):
   yield Header();yield Input(placeholder='Search names, RVA, pseudocode',id='search');yield Input(placeholder='Android process name or PID (USB)',id='target');yield Static('Offline',id='status')
   with Horizontal():
    yield DataTable(id='functions',cursor_type='row')
    with TabbedContent():
     for label,id in [('Pseudocode','pseudo'),('Assembly','assembly'),('Runtime','runtime'),('Call graph','graph'),('Metadata','objects')]:
      with TabPane(label,id=id+'tab'):yield RichLog(id=id,wrap=False,markup=False)
   yield Footer()
  def on_mount(self):
   self.session=None;self.script=None;self.selected=None;self.sid=str(time.time());self.lock=threading.Lock();self.query_one(DataTable).add_columns('RVA','Function','Hits');self.reload();self.action_refresh()
  def reload(self):
   q=self.query_one('#search',Input).value; t=self.query_one(DataTable);t.clear();
   for r in c.execute('SELECT f.*, (SELECT count(*) FROM events e WHERE e.rva=f.rva AND phase=\'enter\') hits FROM functions f WHERE name LIKE ? OR pseudo LIKE ? OR printf(\'0x%x\',rva) LIKE ? ORDER BY rva LIMIT 5000',tuple(['%'+q+'%']*3)):
    t.add_row(hex(r['rva']),r['name'],str(r['hits']),key=str(r['rva']))
  def on_input_changed(self,e):
   if e.input.id=='search':self.reload()
  def on_data_table_row_highlighted(self,e):
   if not e.row_key.value:return
   self.selected=int(e.row_key.value);r=c.execute('SELECT * FROM functions WHERE rva=?',(self.selected,)).fetchone()
   for k in ('pseudo','assembly'):
    w=self.query_one('#'+k,RichLog);w.clear();w.write(Text(r['name']+' '+hex(r['rva'])+'\n'+(r[k] or 'No recovered content')))
  def status(self,s):self.query_one('#status',Static).update(Text(s))
  def action_attach(self):
   try:
    import frida
    target=self.query_one('#target',Input).value.strip();self.action_detach();self.session=frida.get_usb_device(timeout=5).attach(int(target) if target.isdigit() else target);self.script=self.session.create_script(AGENT);self.script.on('message',self.message);self.script.load();self.sid=str(time.time());self.status('Attached; select a verified RVA and press F2')
   except Exception as e:self.status(str(e))
  def message(self,m,data):
   self.call_from_thread(self.record,m)
  def record(self,m):
   if m.get('type')!='send':self.query_one('#runtime',RichLog).write(Text(str(m)));return
   e=m['payload'];c.execute('INSERT INTO events(session,ts,tid,rva,phase,parent) VALUES(?,?,?,?,?,?)',(self.sid,time.time(),e['tid'],e['rva'],e['phase'],e['parent']));c.commit();r=c.execute('SELECT name FROM functions WHERE rva=?',(e['rva'],)).fetchone();self.query_one('#runtime',RichLog).write(Text(f"{e['tid']} {e['phase']} {r[0] if r else hex(e['rva'])}"))
  def action_hook(self):self.change_hook('hook')
  def action_unhook(self):self.change_hook('unhook')
  def change_hook(self,op):
   try:
    if self.script is None or self.selected is None:raise ValueError('Attach and select a function first')
    getattr(self.script.exports_sync,op)(self.selected);self.status(op+' '+hex(self.selected))
   except Exception as e:self.status(str(e))
  def action_refresh(self):
   self.reload();w=self.query_one('#graph',RichLog);w.clear()
   for r in c.execute("SELECT a.name,b.name,count(*) FROM events e JOIN functions a ON a.rva=e.parent JOIN functions b ON b.rva=e.rva WHERE phase='enter' GROUP BY a.name,b.name"):w.write(Text(f'{r[0]} -> {r[1]} ({r[2]})'))
   w=self.query_one('#objects',RichLog);w.clear()
   for r in c.execute('SELECT * FROM objects'):w.write(Text(r[0]+'\n'+r[1][:20000]))
  def action_detach(self):
   if self.session:
    try:self.session.detach()
    except Exception:pass
   self.session=None;self.script=None;self.status('Offline')
 whattheflutter().run()

def main():
 p=argparse.ArgumentParser();p.add_argument('--db',default='whattheflutter.sqlite');s=p.add_subparsers(dest='cmd',required=True);i=s.add_parser('import');i.add_argument('--jadart');i.add_argument('--blutter');i.add_argument('--bias',type=lambda x:int(x,0),default=0);i.add_argument('--binary',required=True);e=s.add_parser('export');e.add_argument('output');s.add_parser('tui');a=p.parse_args();c=db(a.db)
 if a.cmd=='import':
  h=hashlib.sha256(P(a.binary).read_bytes()).hexdigest();old=c.execute("SELECT value FROM meta WHERE key='sha256'").fetchone()
  if old and old[0]!=h:p.error('Binary differs from project; use a new database')
  c.execute('INSERT OR REPLACE INTO meta VALUES(?,?)',('sha256',h));print(ingest(c,a.jadart,a.blutter,a.bias))
 elif a.cmd=='export':export(c,a.output)
 else:tui(c)
if __name__=='__main__':main()
