#!/usr/bin/env python3
"""Reproducible lexical/typed port of the pinned Brevis Wirehair equations.
Reads reference files only; writes only siblings of this script. No algorithm changes.
"""
import re, pathlib, hashlib, json
ROOT=pathlib.Path(__file__).resolve().parent
import os
# The Brevis Wirehair sources: lingua_brevis cōdex/transport_stp/wirehair (or STP_BREVIS_WIREHAIR).
SRC=pathlib.Path(os.environ.get('STP_BREVIS_WIREHAIR', ROOT/'../../../stp_brevis/transport_stp/wirehair'))
PRIM={'n64':'uint64','n32':'uint32','n16':'uint16','n8':'uint8','n1':'bool','z64':'sint64'}
FIELDS={}; FUNCS={}; GLOBAL={}; ALLOCS=0

def ptr(t): return ('ptr',t)
def view(t): return ('view',t)
def arr(t,n): return ('array',t,n)
def isptr(t): return isinstance(t,tuple) and t[0] in ('ptr','single')
def slot_type(t,n):
 if t==ptr('n64') and (n in ('written','hash0','hash1') or re.search(r'_(written|hash0|hash1)_',n)):return ('single','n64')
 return t
def typ(t):
 if isinstance(t,str): return PRIM.get(t,t)
 if t[0]=='single':return '*'+typ(t[1])
 if t[0]=='ptr': return ('[*]' if t[1] in PRIM or isinstance(t[1],tuple) else '*')+typ(t[1])
 if t[0]=='array': return '['+str(t[2])+']'+typ(t[1])
 return { 'n8':'Stp_Wh_Bytes','n16':'Stp_Wh_Terms','n64':'Stp_Wh_Words',view('n16'):'Stp_Wh_TermRows'}[t[1]]

def demem(s):
 # Brevis d35ffb156 inlined memoriam_* calls on slice literals; map them back to the
 # equivalent stp_wh_zero/stp_wh_copy helpers (gf256.8) so the port is unchanged.
 s=re.sub(r'\{ @n8 bulk_dst=([^;]+); @n8 bulk_src=([^;]+); n64 bulk_bytes=([^;]+); memoriam_duplicā\(\[\]n8\.\{\.i=bulk_dst;\.m=bulk_bytes;\},\[\]n8\.\{\.i=bulk_src;\.m=bulk_bytes;\},\); \}',lambda m:f'stp_wh_copy({m[1]}, {m[2]}, {m[3]},);',s)
 s=re.sub(r'memoriam_statue\(\[\]n8\.\{\.i=([^;]+);\.m=([^;]+);\},0,\);',lambda m:f'stp_wh_zero({m[1]}, {m[2]},);',s)
 return re.sub(r'memoriam_duplicā\(\[\]n8\.\{\.i=([^;]+);\.m=([^;]+);\},\[\]n8\.\{\.i=([^;]+);\.m=([^;]+);\},\);',lambda m:f'stp_wh_copy({m[1]}, {m[3]}, {m[2]},);',s)

def preprocess(s):
 s=demem(s)
 s=re.sub(r'/\*.*?\*/','',s,flags=re.S); s=re.sub(r'//[^\n]*','',s)
 # No ISA/assembly substitution: retain precisely the portable implementation.
 out=[]; active=[True]
 for line in s.splitlines():
  if '#sī' in line: active.append(False); continue
  if '#nisī' in line: active[-1]=not active[-1]; continue
  if '#fīnis' in line: active.pop(); continue
  if not all(active): continue
  if re.match(r'\s*#(?:invocā|incorporātus)',line): continue
  if '#incorporā "solver.lbc"' in line:
   out.append(preprocess((SRC/'solver.lbc').read_text())); continue
  if re.match(r'\s*#vulgā\s+\w+\s*;',line): continue
  out.append(line)
 return '\n'.join(out)

TOKEN=re.compile(r'\s+|"(?:\\.|[^"\\])*"|#[\wāēīōū]+|0x[0-9a-fA-F]+|\d+|[\wāēīōū]+|->|<<=|>>=|==|!=|<=|>=|&&|\|\||<<|>>|[+*/&|^\-]=|.',re.U)
class E:
 def __init__(self,c,t,raw=None): self.c=c; self.t=t; self.raw=raw

def co(e,t):
 if e.t==t: return e.c
 if t=='n1': return cond(e)
 if e.t=='zero' and isptr(t): return 'null'
 if isptr(t) and e.t=='literal' and e.c=='0': return 'null'
 if isinstance(t,tuple) and t[0]=='view':
  if isinstance(e.t,tuple) and e.t[0]=='array':return typ(t)+'{i: '+e.c+'.data, m: '+str(e.t[2])+'}'
  return e.c
 if e.t=='literal': return e.c
 return '('+e.c+').('+typ(t)+')'
def cond(e):
 if e.t=='n1': return e.c
 return '('+e.c+' != '+('null' if isptr(e.t) else '0')+')'

class Parser:
 def __init__(self,s,collect=False):
  self.ts=[x for x in TOKEN.findall(s) if not x.isspace()];self.i=0;self.env=dict(GLOBAL);self.collect=collect;self.ret=None;self.pre=[]
 def at(self): return self.ts[self.i] if self.i<len(self.ts) else ''
 def pop(self,x=None):
  v=self.at(); self.i+=1
  if x is not None and x!=v: raise ValueError(f'expected {x!r}, got {v!r} at {self.i}: {self.ts[max(0,self.i-10):self.i+10]}')
  return v
 def ty(self):
  if self.at()=='@': self.pop();return ptr(self.ty())
  if self.at()=='[':
   self.pop();n=None
   if self.at()!=']': n=self.pop()
   self.pop(']');t=self.ty();return view(t) if n is None else arr(t,n)
  return self.pop()
 def type_start(self): return self.at() in PRIM or self.at() in FIELDS or self.at() in ('@','[')
 def expr(self,minp=0):
  tok=self.pop()
  if tok=='(':
   if self.type_start():
    save=self.i
    try:
     t=self.ty();self.pop(')');a=self.expr(90);e=E('('+a.c+').('+typ(t)+')',t,a)
    except ValueError:
     self.i=save;e=self.expr();self.pop(')')
   else: e=self.expr();self.pop(')')
  elif tok in ('!','~','-','+'):
   a=self.expr(90);e=E(('!'+cond(a)) if tok=='!' else '('+tok+a.c+')','n1' if tok=='!' else a.t)
  elif tok=='scālā_adlocā':
   global ALLOCS
   self.pop('<');t=self.ty();self.pop(',');self.pop('>');self.pop('(');n=self.pop();self.pop(',');self.pop(')')
   ALLOCS+=1;name='wh_stack_'+str(ALLOCS);self.pre.append('var '+name+' ['+n+']'+typ(t)+';')
   if t not in PRIM:
    self.pop('.');self.pop('i');e=E('(*'+name+'[0])',ptr(t))
   else: e=E(typ(view(t))+'{i: '+name+'.data, m: '+n+'}',view(t))
  elif tok=='quot_octētī':
   self.pop('(');t=self.ty();self.pop(')');e=E('sizeof('+typ(t)+').(uint64)','n64')
  elif tok.isdigit() or tok.startswith('0x'): e=E(tok,'literal')
  else: e=E(tok,self.env.get(tok,GLOBAL.get(tok,'unknown')))
  while True:
   tok=self.at()
   if tok=='%':
    self.pop();
    if not isptr(e.t): raise ValueError('deref nonpointer '+e.c+' '+str(e.t))
    e=E('('+e.c+').*',e.t[1]);continue
   if tok=='.':
    self.pop();f=self.pop()
    t=e.t;ref=isptr(t);t=t[1] if ref else t
    if isinstance(t,tuple) and t[0] in ('view','array'):
     ft=ptr(t[1]) if f=='i' else 'n64'
     if t[0]=='array':
      if f=='i': e=E('('+e.c+').data',ft);continue
      if f=='m': e=E(str(t[2]),'literal');continue
    else: ft=FIELDS[t][f]
    c='('+e.c+').'+('*.' if ref else '')+f
    if ref:
     c='(*'+c+')';pt=ptr(ft)
     if typ(pt).startswith('[*]'): c+=' .('+typ(pt)+')'
     e=E(c,pt)
    else:e=E(c,ft)
    continue
   if tok=='[':
    self.pop();a=self.expr();count=None
    if self.at()==':': self.pop();count=self.expr()
    self.pop(']');t=e.t
    if isptr(t) and isinstance(t[1],tuple) and t[1][0] in ('array','view'):
     e=E('('+e.c+').*',t[1]);t=e.t
    if t[0]=='array':base='('+e.c+').data';item=t[1]
    elif t[0]=='view':base='('+e.c+').i';item=t[1]
    elif isptr(t):base=e.c;item=t[1]
    else:raise ValueError('index '+e.c+' '+str(t))
    c='('+base+' + '+a.c+')'
    if count is not None:e=E(typ(view(item))+'{i: '+c+', m: '+co(count,'n64')+'}',view(item))
    else:
     if not typ(ptr(item)).startswith('[*]'):c+=' .('+typ(ptr(item))+')'
     e=E(c,ptr(item))
    continue
   if tok=='(':
    self.pop();args=[]
    while self.at()!=')':
     args.append(self.expr())
     if self.at()!=',':break
     self.pop()
    self.pop(')');f=e.c;rt,params=FUNCS.get(f,('n64',[]))
    e=E(f+'('+', '.join(co(a,params[i]) if i<len(params) else a.c for i,a in enumerate(args))+')',rt);continue
   prec={'||':10,'&&':20,'|':30,'^':35,'&':40,'==':45,'!=':45,'<':50,'>':50,'<=':50,'>=':50,'<<':60,'>>':60,'+':70,'-':70,'*':80,'/':80,'?':80}.get(tok,-1)
   if prec<minp:break
   self.pop();b=self.expr(prec+1);a=e
   if tok in ('&&','||'): e=E('('+cond(a)+' '+tok+' '+cond(b)+')','n1')
   elif tok in ('==','!=','<','>','<=','>='):
    if isptr(a.t):bc=co(b,a.t);ac=a.c
    elif isptr(b.t):ac=co(a,b.t);bc=b.c
    else:ac=a.c;bc=b.c
    e=E('('+ac+' '+tok+' '+bc+')','n1')
   elif isptr(a.t) and tok in ('+','-'):
    e=E('('+a.c+' '+tok+' '+(b.raw.c if b.raw and isptr(b.t) else b.c)+')',a.t)
   else:
    t=b.t if a.t=='literal' else a.t
    if t=='n1': t='n64'
    if tok in ('<<','>>'): t='n64' if a.t=='literal' else a.t
    ac=co(a,t) if a.t=='n1' else a.c;bc=co(b,t) if b.t=='n1' else b.c
    if a.t=='literal' and tok in ('<<','>>') and b.t!='literal':ac='('+a.c+').(uint64)'
    e=E('('+ac+' '+('%' if tok=='?' else tok)+' '+bc+')',t)
  return e
 def decl(self,field=False):
  t=self.ty();name=self.pop();self.env[name]=t
  s=name+' '+typ(t) if field else 'var '+name+' '+typ(t)
  if self.at()=='=': self.pop();s+=' = '+co(self.expr(),t)
  self.pop(';');return s+';'
 def block(self):
  self.pop('{');lines=['{']
  while self.at()!='}':lines.extend(self.stmt())
  self.pop();lines.append('}');return '\n'.join(lines)
 def stmt(self):
  tok=self.at();self.pre=[]
  if tok=='sī':
   self.pop();e=self.expr();s='if '+cond(e)+' '+self.block()
   if self.at() in ('nisī','aliter'):
    self.pop()
    if self.at()=='sī':s+=' else '+self.stmt()[0]
    else:s+=' else '+self.block()
   return [s]
  if tok=='dum':
   self.pop();init=None
   if self.type_start():init=self.decl()
   e=self.expr();s='for '+(init+' ' if init else '')+cond(e)+' '+self.block();return [s]
  if tok=='#refer':
   self.pop();e=None if self.at()==';' else self.expr();self.pop(';');return self.pre+['return'+(' '+co(e,self.ret) if e else '')+';']
  if tok in ('#prōcēde','#dēsine'):
   self.pop();self.pop(';');return ['continue;' if tok=='#prōcēde' else 'break;']
  if self.type_start():
   s=self.decl();return self.pre+[s]
  a=self.expr();s=a.c
  if self.at() in ('=','+=','-=','*=','/=','&=','|=','^=','<<=','>>='):
   op=self.pop();b=self.expr()
   s+=' '+op+' '+(b.raw.c if isptr(a.t) and op in ('+=','-=') and b.raw else co(b,a.t))
  self.pop(';');return self.pre+[s+';']
 def top(self):
  lines=[]
  while self.at():
   public=False
   if self.at()=='#vulgā': self.pop();public=True
   local='' if public else '#local '
   tok=self.pop()
   if tok=='prius':
    name=self.pop()
    if self.at()=='ā':
     self.pop();self.pop('scāpō');path=self.pop()[1:-1];self.pop(';');data=(SRC/path).read_bytes();t=arr('n8',str(len(data)));GLOBAL[name]=t
     lines.append(local+'const '+name+' = ['+str(len(data))+']uint8{'+','.join(str(b) for b in data)+'};')
    else:
     self.pop('=');e=self.expr();self.pop(';');GLOBAL[name]='n64';self.env[name]='n64';lines.append(local+'const '+name+' uint64 = '+e.c+';')
   elif tok=='plexus':
    name=self.pop();self.pop('{');fields={};FIELDS[name]=fields;ss=[]
    while self.at()!='}':
     t=self.ty();n=self.pop();t=slot_type(t,n);self.pop(';');fields[n]=t;ss.append(n+' '+typ(t)+';')
    self.pop('}');lines.append(local+'type '+name+' struct {\n'+'\n'.join(ss)+'\n}')
   elif tok=='commūnis':
    t=self.ty();name=self.pop();GLOBAL[name]=t;self.env[name]=t;self.pop('=');self.pop();self.pop('.');self.pop('[');vs=[]
    while self.at()!=']':vs.append(self.pop());self.pop(',')
    self.pop(']');self.pop(';');lines.append('#local const '+name+' = '+typ(t)+'{'+','.join(vs)+'};')
   elif tok=='prōcēdūra':
    if self.at()=='intexenda':self.pop()
    name=self.pop();self.pop('(');params=[];env=dict(GLOBAL)
    rt='void'
    while self.at()!=')':
     if self.at()=='->':self.pop();rt=self.ty();self.pop(';');break
     t=self.ty();n=self.pop();t=slot_type(t,n);self.pop(';');params.append((n,t));env[n]=t
    self.pop(')');FUNCS[name]=(rt,[t for n,t in params]);old=self.env;self.env=env;self.ret=rt
    body=self.block();self.env=old;lines.append(local+'func '+name+'('+', '.join(n+' '+typ(t) for n,t in params)+') '+typ(rt)+' '+body)
   else:raise ValueError('top '+tok+' at '+str(self.i))
  return '\n\n'.join(lines)+'\n'

VIEWS='''// Wirehair bounded views retain the original unsigned 16-byte pointer/count ABI.
type Stp_Wh_Bytes struct { i [*]uint8; m uint64 }
type Stp_Wh_Terms struct { i [*]uint16; m uint64 }
type Stp_Wh_Words struct { i [*]uint64; m uint64 }
type Stp_Wh_TermRows struct { i [*]Stp_Wh_Terms; m uint64 }
'''

def fast_fingerprint(code):
 # The work machine's fingerprint runs each SipHash in one unit (gf256.8 stp_wh_sip_fast,
 # same value) instead of one sip word per unit: only quota accounting differs.
 W='((*(w).*.stp_wh_sip_portable_%s) .([*]%s)).*'
 pat=re.compile(r'(\(\(\*\(w\)\.\*\.stp_wh_sip_portable_key1_94\) \.\(\[\*\]uint64\)\)\.\* = 0x[0-9a-f]+;\n)\(\(\*\(w\)\.\*\.stp_wh_sip_portable_return_pc\) \.\(\[\*\]uint64\)\)\.\* = (\d+);\n\(\(\*\(w\)\.\*\.pc\) \.\(\[\*\]uint64\)\)\.\* = 823;\n')
 call='stp_wh_sip_fast(%s, %s, %s, %s)'%(W%('data_91','[*]uint8'),W%('len_92','uint64'),W%('key0_93','uint64'),W%('key1_94','uint64'))
 code,n=pat.subn(lambda m:m[1]+'((*(w).*.return_n64) .([*]uint64)).* = '+call+';\n((*(w).*.pc) .([*]uint64)).* = '+m[2]+';\n',code)
 assert n==2,n
 return code

def run():
 # Register declarations/signatures before expression emission (forward calls).
 texts={n:preprocess((SRC/(n+'.lbc')).read_text()) for n in ('tools','identity','codec','cache')}
 texts['tools']+='''
 prōcēdūra lege_n64_partim_sine_gradū(@n8 p; n64 n; -> n64;) {
 n64 x = 0; dum n64 i = 0; i < n { x |= (n64)(p + (@n8)i)% << (i * 8); i += 1; } #refer x; }
 prōcēdūra lege_n64_sine_gradū(@n8 p; -> n64;) { #refer lege_n64_partim_sine_gradū(p, 8,); }
 '''
 # Wirehair portable GF operations are handwritten, with exact reference tables.
 FUNCS.update({n:(rt,args) for n,rt,args in [
 ('stp_wh_zero','void',[ptr('n8'),'n64']),('stp_wh_copy','void',[ptr('n8'),ptr('n8'),'n64']),
 ('stp_wh_xor','void',[ptr('n8'),ptr('n8'),'n64']),('stp_wh_scale','void',[ptr('n8'),'n64','n64']),
 ('stp_wh_muladd','void',[ptr('n8'),ptr('n8'),'n64','n64']),('stp_wh_gf_mul','n64',['n64','n64']),('stp_wh_gf_inv','n64',['n64'])]})
 for s in texts.values():
  p=Parser(s)
  while p.at():
   if p.at()=='#vulgā':p.pop()
   if p.at()=='plexus':
    p.pop();name=p.pop();p.pop('{');FIELDS[name]={}
    while p.at()!='}':t=p.ty();n=p.pop();t=slot_type(t,n);p.pop(';');FIELDS[name][n]=t
    p.pop()
   elif p.at()=='prōcēdūra':
    p.pop()
    if p.at()=='intexenda':p.pop()
    name=p.pop();p.pop('(');args=[];rt='void'
    while p.at()!=')':
     if p.at()=='->':p.pop();rt=p.ty();p.pop(';');break
     t=p.ty();n=p.pop();t=slot_type(t,n);p.pop(';');args.append(t)
    p.pop(')');FUNCS[name]=(rt,args);p.pop('{');depth=1
    while depth:
     t=p.pop();depth+=(t=='{')-(t=='}')
   else:
    while p.pop()!=';':pass
 for n,s in texts.items():
  code=Parser(s).top()
  imports={'tools':'','identity':'using #import _ "tools"\n','codec':'using #import _ "tools"\nusing #import _ "gf256"\nusing #import _ "identity"\n','cache':'using #import _ "codec"\n'}[n]
  # Identity's private SipHash round is duplicated into codec's continuation owner.
  if n=='codec':
   sip=Parser(texts['identity'].split('#vulgā prōcēdūra stp_wh_sip_portable')[0]).top()
   code=sip+'\n'+code
  code=code.replace('lege_n64_partim_sine_gradū','wh_read_partial').replace('lege_n64_sine_gradū','wh_read_word')
  if n=='codec': code=fast_fingerprint(code)
  (ROOT/(n+'.8')).write_text('// Pure Eight port of '+n+'.lbc; BSD-3-Clause; see license.\n'+imports+(VIEWS if n=='tools' else '')+code)
 data=''
 for name in ('mul','inv'):
  b=(SRC/('gf256_'+name+'.table')).read_bytes()
  data+='#local const wh_gf_'+name+'_bytes = ['+str(len(b))+']uint8{'+','.join(str(x) for x in b)+'}\n'
  data+='const wh_gf_'+name+' = Stp_Wh_Bytes{i: wh_gf_'+name+'_bytes.data, m: '+str(len(b))+'}\n'
 (ROOT/'gf256_tables.8').write_text('using #import _ "tools"\n'+data)
 (ROOT/'license').write_bytes((SRC/'license').read_bytes())
 (ROOT/'source-hashes.json').write_text(json.dumps({p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(SRC.iterdir()) if p.is_file()},indent=2)+'\n')
if __name__=='__main__':run()
