# Offline design specimen renderer; no product/provider execution.
import json,pathlib,collections,tiktoken
D=pathlib.Path(__file__).resolve().parent; enc=tiktoken.get_encoding('o200k_base')
read=lambda name:[json.loads(x) for x in (D/name).read_text(encoding='utf-8').splitlines()]
R=read('DP03_FinalScopedAtomRegistry.jsonl'); by={x['key']:x for x in R}
examples=json.loads((D/'DP03_FinalScopedRenderExamples.json').read_text(encoding='utf-8'))['examples']
jt=lambda v:json.dumps(v,separators=(',',':'),ensure_ascii=False)
tables={n:{x['op_id']:x for x in read(f)} for n,f in [('n','OpcodeSchema.normalized.jsonl'),('c','DP04_CardProjection.design.jsonl'),('s','DP04_OpcodeSlots.jsonl'),('v','DP05_FinalOpcodeValidationRows.jsonl')]}
src={f:read(f) for f in {x['source_ref']['path'].split('/')[-1] for x in R}}
def fieldfmt(v):
 k=v['kind']
 if k=='ref':return '@'+v['id']
 if k=='constant':return '='+jt(v['value'])
 if k=='primitive':return 'P'+jt(v['schema'])
 if k=='enum':return 'E'+jt(v['values'])
 if k=='record':return '{'+','.join(f['name']+':'+fieldfmt(f['codec']) for f in v['fields'])+'}'
 if k=='union':return 'U('+','.join(fieldfmt(y) for y in v['variants'])+')'
 if k=='list':return 'L('+fieldfmt(v['item'])+','+str(v['min'])+','+str(v['max'])+','+str(v['unique'])+')'
 if k=='format_constant':return 'F('+jt(v['canonical'])+','+jt(v['compact'])+')'
 if k=='ordered_slots':return 'S'+jt(v['slots'])
 raise ValueError(k)
def branch(v,allowed):
 if v['kind']=='union' and all(x['kind']=='ref' for x in v['variants']):
  return {**v,'variants':[x for x in v['variants'] if x['id'] in allowed]}
 return v
def rowm(op):
 n,c,s,v=(tables[a][op] for a in 'ncsv')
 assert c['operands']==s['operand_slots'] and c['attrs']==s['attribute_slots']
 assert c['result']==n['result_type_rule']==s['result_type_rule']==v['result_rule']
 assert c['effects']==n['effects']
 assert c.get('row_predicates',n['validator']['row_predicates'])==n['validator']['row_predicates']==v['row_predicates_exact']
 assert c.get('reference_rule',n['reference_transition']['rule'])==n['reference_transition']['rule']==s.get('reference_rule',n['reference_transition']['rule'])==v['reference_transition']['rule']
 # Same wire slot codec carried once in selected DP04 descriptor; declarations map actual record.
 role=[(o['role'],o['source'],o['cardinality']['kind'],o['cardinality'].get('min'),o['cardinality'].get('max'),o['type']) for o in n['operand_roles']]
 attrs=[(a['name'],a['slot'],a['required'],a['codec'],a.get('enum'),a.get('type_rule')) for a in n['required_attrs']]
 pred=[(p['source_predicate'],p['classification']) for p in v['row_predicates']]
 meaning=n['reference_transition']['rule']
 # Positional TypeRule descriptor inverse fixed for selected tags; retain all original type-rule fields.
 def tf(t):
  tag=t['tag']
  if tag=='PREDICATE':
   assert set(t)=={'tag','contract_expression'};return ['P',t['contract_expression']]
  if tag=='DOMAIN_VAR':
   assert set(t)=={'tag','domain','var','text'};return ['DV',t['domain'],t['var'],t['text']]
  if tag=='EXISTING_VAR':
   assert set(t)=={'tag','var','text'};return ['EV',t['var'],t['text']]
  if tag=='ABSENT_RESULT':
   assert set(t)=={'tag','text'};return ['A',t['text']]
  return t
 role=[x[:-1]+(tf(x[-1]),) for x in role]
 pred=[('=T' if a==meaning else a,b) for a,b in pred]
 return op+' '+jt([role,attrs,tf(c['result']),c['effects'],c['trap_conditions'],pred,meaning,v.get('reference_algorithm_rule'),v.get('result_binding'),c.get('domain_contract_ref'),c.get('semantic_forward_conditions')])
# Scope fixture assumes confirmed one local entry, fixed u64 signature, no variadic/foreign/effects,
# no aggregate/metadata/lifecycle use, explicit empty containers; not a proof for arbitrary raw requests.
codec_by={r['definition_id']:r['descriptor'] for r in src['DP04_CodecDefinitionTable.jsonl']}
base_empty={'Module.globals','Module.imports','Module.dependencies','Block.phis','FunctionAttributes.handler_scopes','FunctionAttributes.cleanup_policies','UnwindPolicy.escaping_exception_types','Metadata.global_bindings','Metadata.initializers','Metadata.finalizers','Metadata.annotations','EffectSet'}
choice={'BorrowPolicy':'NONE','VariadicPolicy':'FIXED','UnwindPolicy.return_error':'NONE','UnwindPolicy.invoke_error_payload':'NONE','UnwindPolicy.foreign_unwind':'FORBID','FunctionAttributes.external_name':'SOME','FunctionAttributes.extern_conversion_ref':'SOME','FunctionAttributes.result_policy':'COPY','ParameterAttributes.binding':'FIXED','ParameterAttributes.extern_conversion_ref':'SOME','ParameterAttributes.required_alignment':'NONE','Metadata.source_provenance_ref':'NONE','Metadata.dependency_lock_ref':'NONE','Metadata.source_map_ref':'NONE','Metadata.source_embedding':'OMIT','Signature.result_type':'SOME','ConstantValue':'LITERAL'}
def scoped_codec(defid, allowed, empty, wrap):
 refs=set()
 def fmt(v,path):
  k=v['kind']
  if k=='ref':
   refs.add(v['id']);return '@'+v['id']
  if k=='list':
   if path in empty:return 'L([];global='+str(v['min'])+','+str(v['max'])+','+str(v['unique'])+';scope=empty)'
   return 'L('+fmt(v['item'],path+'[]')+','+str(v['min'])+','+str(v['max'])+','+str(v['unique'])+')'
  if k=='record':
   return '{'+','.join(f['name']+':'+fmt(f['codec'],path+'.'+f['name']) for f in v['fields'])+'}'
  if k=='union':
   orig=v['variants']; variants=orig
   if path in ['Instruction','PureConstantNode','Terminator','TypeDecl','LiteralValue','SymbolRef']:
    variants=[x for x in orig if x['kind']=='ref' and x['id'] in allowed]
   if path in choice:
    variants=[x for x in orig if x['kind']=='record' and any(f['name']=='kind' and f['codec']['kind']=='constant' and f['codec']['value']==choice[path] for f in x['fields'])]
    assert len(variants)==1,path
   return 'U('+','.join(fmt(x,path+'/'+str(orig.index(x))) for x in variants)+')'+(' [scope]' if variants!=orig else '')
  if k=='ordered_slots':
   def refscan(z):
    if isinstance(z,dict):
     if z.get('kind')=='ref':refs.add(z['id'])
     for a in z.values():refscan(a)
    elif isinstance(z,list):
     for a in z:refscan(a)
   refscan(v);return 'S'+jt(v['slots'])
  return fieldfmt(v)
 return defid+'='+fmt(codec_by[defid],defid),refs
def render_codec(allowed,empty,wrap):
 todo=['Root']; done={}
 while todo:
  n=todo.pop()
  if n in done:continue
  text,dep=scoped_codec(n,allowed,empty,wrap)
  done[n]=text;todo.extend(sorted(dep))
 return list(done.values())
MEANINGS={}
FRAGMENT_PROOFS={}
for e in examples:
 sel=e['selected_keys']; ops=e['allowed_ops']+['module.export']; allowed=set('Op_'+x for x in ops)|set('TypeDecl_'+x for x in e['type_kinds'])|{'Lit_INT','Ref_FUNCTION'}
 sections=collections.defaultdict(list)
 for key in sel:
  f,line=key.split('#');x=by[key];row=src[f][int(line)-1];p={k:row[k] for k in x['semantic_projection'] if k in row}
  if f=='DP04_CodecDefinitionTable.jsonl':
   desc=p['descriptor']; did=p['definition_id']
   if did in ['Instruction','PureConstantNode','Terminator','TypeDecl','LiteralValue']:
    desc=branch(desc,allowed)
    sections['codec'].append(did+' [scope-selected branches]='+fieldfmt(desc))
   else:sections['codec'].append(did+'='+fieldfmt(desc))
  elif f in ['OpcodeSchema.normalized.jsonl','DP04_CardProjection.design.jsonl','DP04_OpcodeSlots.jsonl','DP05_FinalOpcodeValidationRows.jsonl']:pass
  else:sections[f].append(jt(p))
 sections['op_join']=[rowm(op) for op in ops]
 wrap=e['id']=='wrap_add'
 empty=set(base_empty)
 if not wrap:empty|={'Module.constants','Block.instructions'}
 sections['codec']=render_codec(allowed,empty,wrap)
 def choose_rules(name, selected):
  sections[name]=[]
  for row in src[name]:
   if row['id'] in selected:
    for ordinal in selected[row['id']]:
     sections[name].append(row['id']+'#'+str(ordinal)+': '+row['rules'][ordinal-1])
 # Split mixed prose by exact source substrings with explicit scope rationale. Record exact UTF-8 offset ranges.
 fragproof=[]
 def select_fragments(fid,ordinal,pieces,basis):
  row=next(r for r in src['DP05_FinalSemanticCoreContract.jsonl'] if r['id']==fid)
  original=row['rules'][ordinal-1]
  emitted=[];spans=[]
  for begin,end in pieces:
   lo=original.index(begin) if begin else 0
   hi=original.index(end,lo)+len(end) if end else len(original)
   assert hi>lo
   emitted.append(original[lo:hi]);spans.append((len(original[:lo].encode()),len(original[:hi].encode())))
  fragproof.append({'id':fid,'rule_ordinal':ordinal,'source_utf8_spans':spans,'exclusion_basis':basis,'source_rule':original})
  return fid+'#'+str(ordinal)+': '+' '.join(emitted)
 sections['DP05_FinalSemanticCoreContract.jsonl']=[
 select_fragments('DP05-FINAL-ENTRY',3,[(None,None)],'static vs runtime classification applies'),
 select_fragments('DP05-FINAL-TYPES',1,[(None,'duplicate/unknown reject.'),('D07 checked size/stride/layout profile',None)],'scalar int only; no aggregate or indirection storage cycle'),
 select_fragments('DP05-FINAL-UNIFY',1,[(None,'not SSA operands.'),('DOMAIN exact builtin','explicit declared result anchor'),('PREDICATE dispatch','catalog.'),('Unification solves',None)],'selected exact scalar role tags DOMAIN/DOMAIN_VAR/EXISTING_VAR/PREDICATE; aggregate/vector/option-dependent type predicates absent'),
 select_fragments('DP05-FINAL-UNIFY',2,[(None,'compare declared value.'),('no declaration/terminator SSA result.','not English predicate evaluator.')],'no helpers, flags, CAS, dynamic service or call returns'),
 select_fragments('DP05-FINAL-UNIFY',3,[(None,'INT membership ten IDs'),('Never treat free-text',None)],'scalar u64 only, no FP/vector/parametric/reference/helper roles'),
 select_fragments('DP05-FINAL-CFG',1,[(None,'entry exactly one existing block no actual incoming edges and no phi.'),('Edges sole object definition','no position-based fallthrough.')],'only one entry block terminating ret, no other branch, phi, cycle or unreachable node'),
 select_fragments('DP05-FINAL-DOMINANCE',1,[('Same block Phi before instruction 0',None)],'single block only; preserve ordered definitions; algorithmic CFG traversal is independent validator implementation'),
 select_fragments('DP05-FINAL-EFFECTS',1,[(None,'separately for ordering;'),('Require subset',None)],'pure arithmetic/export declaration, empty effect sets, no memory, alloc, atomic, service, internal calls or lifecycle'),
 select_fragments('DP05-FINAL-DECLARATIONS',1,[(None,'No generic runtime opcode for declarations.')]+([('Acyclic constant graph','required constant trap/limit fails before lower.')] if wrap else []),'all declaration distinction and constant semantics where actual literal; no symbols/global storage or lifecycle'),
 select_fragments('DP05-FINAL-DECLARATIONS',2,[(None,None)],'exact native vs private ABI identities and disallowed role aliases apply'),
 select_fragments('DP05-FINAL-REFERENCE',2,[(None,'before side effect;'),('compute pure output then commit','compute pure output then commit'),('Preserve original first trap/node/lane','never speculative execute.')],'only pure scalar transitions and pre-effect semantic step; no memory/service/frame cleanup/scheduler path'),
 select_fragments('DP05-FINAL-REFERENCE',3,[(None,None)],'outcome distinction and budget boundary applies')
 ]
 FRAGMENT_PROOFS[e['id']]=fragproof
 choose_rules('CoreContracts.concrete.jsonl',{'TYPE-IDENTITY':[1,3],'D04-FORMAT':[1,2,3],'D04-RECORD-SURFACES':[1],'CFG-OWNERSHIP':[1,2],'CFG-VALIDATION':[1],'CFG-EDGE-TRANSITIONS':[3],**({'INT-DOMAINS':[1,2]} if wrap else {})})
 choose_rules('DP09_FinalCallFrameUnwindContract.jsonl',{'DP09-SIGNATURE':[1,2,5],'DP09-CALL-RESULTS':[1]})
 for f in ['DP09_FinalVariadicContract.jsonl','DP09_FinalABITypeMatrix.jsonl','DP10_FinalServiceContract.jsonl','DP07_ResultBindingIntegration.jsonl','DP07_ResultOpcodeBindings.jsonl']:sections.pop(f,None)
 if wrap:
  choose_rules('DP06_FinalNumericSemantics.jsonl',{'DP06-INT-DOMAIN':[1,2],'DP06-INT-ARITH':[1]})
  choose_rules('DP07_FinalAggregateContract.jsonl',{'DP07-FINAL-CONSTANTS':[1]})
  nb=next(r for r in src['DP06_FinalNumericOpcodeBindings.jsonl'] if r['op_id']=='int.add'); n=tables['n']['int.add']
  for k,nk in [('operand_roles','operand_roles'),('required_attrs','required_attrs'),('normalized_result_type_rule','result_type_rule'),('type_constraints','type_constraints'),('trap_conditions','trap_conditions')]:assert nb[k]==n[nk],k
  assert nb['reference_transition_rule']==n['reference_transition']['rule']==nb['result_contract']['detail']
  sections['DP06_FinalNumericOpcodeBindings.jsonl']=[jt({'op_id':'int.add','result_contract':{k:v for k,v in nb['result_contract'].items() if k!='detail'},'semantic_step':nb['semantic_step']})]
  # Operation-row projection: provenance/static source references live in proof; identical result binding already joined.
  cr=next(r for r in src['DP07_FinalOperationRows.jsonl'] if r['op_id']=='constant.declare')
  assert cr['result_binding']==tables['v']['constant.declare']['result_binding']
  sections['DP07_FinalOperationRows.jsonl']=[jt({k:cr[k] for k in ['value_transition','runtime_preconditions']})]
 # Exact native target ABI logical binding, selected scalar type and native boundary rules.
 native_abi=next(r for r in src['DP09_FinalWireABIBindings.jsonl'] if r['id']=='DP09-ABI-T-LX')
 typ=next(r for r in src['DP09_FinalABITypeMatrix.jsonl'] if r['id']=='T-LX/int')
 sections['DP09_FinalWireABIBindings.jsonl']=[jt({k:native_abi[k] for k in ['wire_abi_id','wire_calling_convention_id','display_abi','scope_rule','rejection']})]
 sections['DP09_FinalABITypeMatrix.jsonl']=[jt({k:typ[k] for k in ['kind','internal','external_class','external_rule','missing_explicit_conversion']})]
 # Actual DP10 declaration rows retain operational semantics, duplicate slot/source/trace fields already in op join or proof.
 lifecycle=[r for r in src['DP10_ModuleLifecycleRows.jsonl'] if r['op_id'] in ('module.export','function.declare')]
 sections['DP10_ModuleLifecycleRows.jsonl']=[jt({k:r[k] for k in ['op_id','normal_transition','known_error'] if k in r}) for r in lifecycle]
 # Distinct role predicate clauses; exact repeated wording dictionary, full applicability in validator.
 roles=[]
 for key in sel:
  f,line=key.split('#')
  if f=='DP05_FinalRolePredicateCatalog.jsonl':
   r=src[f][int(line)-1]
   roles.append([r['predicate_term'],r['family'],r['static_and_runtime_boundary']])
 sections['DP05_FinalRolePredicateCatalog.jsonl']=[]
 role_groups=collections.defaultdict(list)
 for term,fam,rule in roles:role_groups[(fam,rule)].append(term)
 for (fam,rule),terms in role_groups.items():sections['DP05_FinalRolePredicateCatalog.jsonl'].append(jt([fam,terms,rule]))
 traps=[]
 for key in sel:
  f,line=key.split('#')
  if f=='DP04_TrapConditionCrosswalk.jsonl':
   r=src[f][int(line)-1]
   traps.append(r)
 sections['DP04_TrapConditionCrosswalk.jsonl']=[traps[0]['rule']] if traps else []
 sections['DP04_TrapConditionCrosswalk.jsonl'] += [jt([r['source_condition'],[o for o in r['op_ids'] if o in ops],r['candidate_trap_kinds'],r['classification']]) for r in traps]
 print(e['id'],'components',[(k,len(enc.encode('\n'.join(v)))) for k,v in sections.items()])
 MEANINGS[e['id']]='\n'.join(k+':\n'+'\n'.join(v) for k,v in sections.items())
 print('compact+dedup only',sum(len(enc.encode('\n'.join(v))) for v in sections.values()),'tokens + full discovery2958 twice')


import hashlib
def sha(raw):return hashlib.sha256(raw).hexdigest()
# Full discovery group by exact record kind/effect classes/capability ID and common exact ID suffixes.
norm=list(tables['n'].values());routes={x['op_id']:x for x in read('C16_OpcodeTargetRoutes.candidate.jsonl')}
assert len(norm)==len(routes)==349
target_order=['T-LX','T-LA','T-LR','T-WX','T-WA','T-MX','T-MA']
status=[tuple((routes[r['op_id']]['targets'][t]['required'],routes[r['op_id']]['targets'][t]['product_support_state'],routes[r['op_id']]['targets'][t]['native_witness']) for t in target_order) for r in norm]
assert len(set(status))==1 and all(x==(True,'UNSUPPORTED','UNKNOWN') for x in status[0])
g=collections.defaultdict(list)
for r in sorted(norm,key=lambda q:(q['capability_id'],q['record_kind'],q['op_id'])):g[(r['capability_id'],r['record_kind'],tuple(r['effects']))].append(r['op_id'])
kinds={k:i for i,k in enumerate(dict.fromkeys(k for c,k,e in g))}
effects={e:i for i,e in enumerate(dict.fromkeys(e for c,k,e in g))}
def prefixpair(cap,op):
 a=cap.split('.');b=op.split('.');n=0
 while n<min(len(a),len(b)) and a[-n-1]==b[-n-1]:n+=1
 if n==0:return None
 return '.'.join(b[:-n]),'.'.join(a[:-n])
freq=collections.Counter(prefixpair(cap,ops[0]) for (cap,k,e),ops in g.items() if len(ops)==1 and cap!=ops[0])
maps={p:i for i,p in enumerate(p for p,n in freq.items() if p is not None and n>=3)}
groups=collections.defaultdict(list)
seen={}
for (cap,k,e),ops in g.items():
 p=prefixpair(cap,ops[0]) if len(ops)==1 else None
 c='=' if ops==[cap] else '@'+str(maps[p]) if p in maps else cap
 if c.startswith('@'):
  old,new=p;suffix=ops[0][len(old)+1:] if old else ops[0]
  assert ((new+'.') if new else '')+suffix==cap
 groups[(kinds[k],effects[e])].append(','.join(ops)+':'+c)
 for op in ops:assert op not in seen;seen[op]=(cap,k,e)
assert len(seen)==349
orig_catalog=json.loads((D/'DP03_FinalScopedRenderExamples.json').read_text(encoding='utf-8'))['full_catalog'].splitlines()
fullcat='Complete discovery catalog. Each group has record-kind index/effect-class index then op IDs:capability ID. Comma joins exact op IDs. "=" means same singleton ID; @n substitutes the declared exact prefix at dot boundary leaving the suffix. Empty prefix leaves original suffix. All 349 required on targets '+','.join(target_order)+'. Current design product support UNSUPPORTED; actual native witness UNKNOWN. No authority follows from membership. Both formats same capabilities. Full attribute meanings through selected closure.\nKinds '+','.join(str(i)+'='+k for k,i in kinds.items())+'\nEffect classes '+','.join(str(i)+'='+('/'.join(e) or 'EMPTY') for e,i in effects.items())+'\nPrefix map '+','.join(str(i)+':'+p[0]+'>'+p[1] for p,i in maps.items())+'\n'+'\n'.join(str(k)+','+str(e)+' '+ ' '.join(items) for (k,e),items in groups.items())+'\n'+'\n'.join(orig_catalog[-4:])
# More compact reversible prefix+suffix rows. Exact reconstruction verified each pair.
suffix_groups=collections.defaultdict(list)
for r in sorted(norm,key=lambda x:(x['capability_id'],x['record_kind'],x['op_id'])):
 cap,op=r['capability_id'],r['op_id'];a=cap.split('.');b=op.split('.');n=0
 while n<min(len(a),len(b)) and a[-n-1]==b[-n-1]:n+=1
 if n:
  cp,opre,suf=a[:-n],b[:-n],b[-n:]
  if cap==op and len(suf)>1:
   m=min(2,len(suf)-1);cp=opre=suf[:m];suf=suf[m:]
  mode='mapped'
 else:
  m=min(2,len(b)-1);opre=b[:m];cp=[cap];suf=b[m:];mode='fixed'
 suffix_groups[(kinds[r['record_kind']],effects[tuple(r['effects'])],'.'.join(opre),'.'.join(cp),mode)].append('.'.join(suf))
suffix_lines=[]
for (ki,ei,op,cap,mode),suffixes in suffix_groups.items():
 suffix_lines.append(f'{ki},{ei},{op},{cap if mode=="mapped" else "!"+cap} '+','.join(suffixes))
 for suffix in suffixes:
  rid=((op+'.') if op else '')+suffix
  cid=((cap+'.') if cap else '')+suffix if mode=='mapped' else cap
  assert seen[rid][0]==cid
fullcat='Full catalog group kindIndex,effectIndex,opPrefix,capPrefix then suffixes. Dot-join each suffix to each prefix (empty leaves suffix), !cap fixed full capability ID. All349 required on T-LX T-LA T-LR T-WX T-WA T-MX T-MA; product UNSUPPORTED, actual witness UNKNOWN. Both formats same semantic capability. No authority. Kind dictionary '+','.join(kinds)+'; effect dictionary '+','.join('/'.join(e) for e in effects)+'\n'+'\n'.join(suffix_lines)+'\n'+'\n'.join(orig_catalog[-4:])
print('full discovery',len(fullcat.encode()),len(enc.encode(fullcat)),len(seen),'ops')
# Exact transitive output wire schema, abbreviated deterministic JSON-Schema grammar.
sfiles=['DP03_FinalModelContracts.schema.json','DP02_FinalRequestEnvelope.schema.json','DP19_Evidence.draft.schema.json']
schemas={f:json.loads((D/f).read_text(encoding='utf-8'))['$defs'] for f in sfiles}
def wire(root):
 todo=[(sfiles[0],root)]; selected={}
 def scan(v,f):
  if isinstance(v,dict):
   if '$ref' in v:
    a,b=v['$ref'].split('#/$defs/');todo.append((a or f,b))
   for z in v.values():scan(z,f)
  elif isinstance(v,list):
   for z in v:scan(z,f)
 while todo:
  f,k=todo.pop()
  if (f,k) in selected:continue
  v=schemas[f][k]
  if root=='ModelResponse' and k=='ModelResponse':
   v=next(x for x in v['oneOf'] if x['properties']['representation_kind']['const']=='SYMBOL')
  selected[(f,k)]=v;scan(v,f)
 names=collections.Counter(k for f,k in selected)
 def alias(f,k):return k if names[k]==1 else f.split('_')[0]+'.'+k
 def fmt(v,f):
  if '$ref' in v and len(v)==1:
   a,b=v['$ref'].split('#/$defs/');return '@'+alias(a or f,b)
  if 'const' in v and len(v)==1:return '='+jt(v['const'])
  if 'enum' in v and set(v)<= {'type','enum'}:return 'E'+jt(v['enum'])+(':'+v['type'] if 'type' in v else '')
  if v.get('type')=='object' and 'properties' in v:
   req=set(v.get('required',[]));s='R{'+','.join(k+('!' if k in req else '?')+':'+fmt(z,f) for k,z in v['properties'].items())+'}'
   rest={k:z for k,z in v.items() if k not in ['type','properties','required']}
   if rest.get('additionalProperties')==False:s+=' closed';del rest['additionalProperties']
   if rest:s+=' '+jt(rest)
   return s
  if v.get('type')=='array' and 'items' in v:return 'L('+fmt(v['items'],f)+','+jt({k:z for k,z in v.items() if k not in ['type','items']})+')'
  if 'oneOf' in v and len(v)==1:return 'U('+','.join(fmt(z,f) for z in v['oneOf'])+')'
  return jt(v)
 # Deduplicate exact repeated rendered subtree values, prioritizing longer atomic repeated Value forms.
 rendered=[alias(f,k)+'='+fmt(v,f) for (f,k),v in selected.items()]
 occurrences=collections.Counter()
 def count(v,f):
  if isinstance(v,dict):
   if 'type' in v or 'oneOf' in v:
    t=fmt(v,f)
    if len(t)>30:occurrences[t]+=1
   for z in v.values():count(z,f)
  elif isinstance(v,list):
   for z in v:count(z,f)
 for (f,k),v in selected.items():count(v,f)
 dictionary=[]
 for text,n in sorted(occurrences.items(),key=lambda z:-len(z[0])):
  actual=sum(line.count(text) for line in rendered)
  if actual<2:continue
  iid='Q'+str(len(dictionary)+1)
  rendered=[line.replace(text,'@'+iid) for line in rendered]
  dictionary.append(iid+'='+text)
 return 'Wire notation R record (!required, ?optional), closed unknown+extra disallowed; @ ref; = const; E enum; L array with exact restrictions; U exactly one; inline JSON constraints.\n'+'\n'.join(dictionary+rendered)
intake_wire=wire('IntakeCandidate');generate_wire=wire('ModelResponse')
def exact_rules(f,selections):
 by={x['id']:x for x in read(f)}
 return '\n'.join(k+'#'+str(i)+' '+by[k]['rules'][i-1] for k,indices in selections.items() for i in indices)
intake_meaning=exact_rules('DP02_FinalSemanticContract.jsonl',{'DP02-FINAL-SOURCE':[3,4],'DP02-FINAL-INTAKE-CONFIRMATION':[2],'DP02-FINAL-CLAUSE-CAPABILITY':[2,4]})
# Source-obligation key and enums are part of exact active IntakeCandidate wire schema.
intake_source=next(r for r in read('DP02_FinalSemanticContract.jsonl') if r['id']=='DP02-FINAL-SEMANTIC-DEMAND-SCOPE')
intake_fragments=[]
for ordinal,pieces,basis in [(1,[('Validate untrusted','D02 Meaning.span Value.'),('UNKNOWN/NA cannot certify','otherwise grounded obligation.'),('Effect conditions remain actual Clause/plan.','Effect conditions remain actual Clause/plan.'),('No model claim',None)],'Exact enum domains in IntakeCandidate schema; repeated KNOWN span rule already SOURCE#3; compiler failure stages not model-produced.'),(2,[(None,'actual immutable source/confirmation evidence.'),('ABI/effect needs',None)],'Trusted accepted CapabilityClaim fields, source refs and affected operation IDs internal to confirmed plan, not model proposal.')]:
 original=intake_source['rules'][ordinal-1];out=[];spans=[]
 for begin,end in pieces:
  lo=original.index(begin) if begin else 0
  hi=original.index(end,lo)+len(end) if end else len(original)
  assert hi>lo
  out.append(original[lo:hi]);spans.append((len(original[:lo].encode()),len(original[:hi].encode())))
 intake_meaning+='\nDP02-FINAL-SEMANTIC-DEMAND-SCOPE#'+str(ordinal)+': '+' '.join(out)
 intake_fragments.append({'rule_ordinal':ordinal,'source_utf8_spans':spans,'basis':basis,'source_rule':original})
# Design-only fixture conversion profile. Exact local bytes and identity, no assertion of registered authority.
fixture_conversion={'id':'fixture.T-LX.uint64.fixed.native','version':'design-probe-1','logical_type':'u64','native_decl':'uint64_t(uint64_t)','target':'T-LX','abi':'DP09-ABI-T-LX','calling_convention':'DP09-ABI-T-LX','param':{'mode':'COPY','logical_bits':64,'native_bits':64,'signed':False,'alignment_bytes':8,'conversion':'IDENTITY_BITS'},'result':{'mode':'COPY','logical_bits':64,'native_bits':64,'signed':False,'alignment_bytes':8,'conversion':'IDENTITY_BITS'},'variadic':'FIXED','return_error':'NONE','escaping_exception_types':[],'foreign_unwind':'FORBID','effect_scope':[]}
fixture_bytes=jt(fixture_conversion).encode()
conversion_ref={'id':fixture_conversion['id'],'version':fixture_conversion['version'],'sha256':sha(fixture_bytes)}
fmt_registry=read('DP24_FinalFormatRegistry.jsonl')
sem_asset=D/'DP05_FinalSemanticProfile.json'
core_legend='Symbol grammar {fields}: AIC objects sorted ASCII keys, AIC-K arrays ordered fields. @Ref exact descriptor; = constant; P primitive schema; E enum; U union; L(item,min,max,unique); S slots; F canonical/compact. [scope] selected branch; global validator unchanged. Op columns role/source/cardinality/min/max/type, attr name/slot/required/codec/enum/type, result,effects,traps,predicate/class (=T means exact transition),transition,algorithm,result binding,domain,conditions. TypeRule P(expr)=PREDICATE; DV(domain,var,text)=DOMAIN_VAR; EV(var,text)=EXISTING_VAR; A(text)=ABSENT_RESULT.'
sys_i='AICompiler request understanding phase. Return exact AIC.IntakeCandidate/2 as a single UTF-8 JSON value. Propose source-backed clauses and needs; unknown material conditions become explicit questions. No IR, accepted grant, or independent oracle claim.'
sys_g='AICompiler symbol generation phase. Return exact ModelResponse/1 SYMBOL wrapper as a single UTF-8 JSON value, symbol_or_patch exact selected AIC text. No Markdown/preamble; no patch, hidden effect, unknown meaning branch, new permission, or oracle result. Related IDs are claims only.'
def generation(system,user):
 return {'model':'gpt-6-luna','input':[{'role':'system','content':system},{'role':'user','content':user}],'reasoning':{'effort':'medium'},'text':{'format':{'type':'text'}},'tools':[],'truncation':'disabled','store':False,'background':False,'stream':False,'service_tier':'default','max_output_tokens':8192}
results=[]
specimens={}
for e in examples:
 case=e['id']; name='aic_identity' if case=='identity' else 'aic_wrap_add'
 raw=('Export native '+name+' as uint64_t '+name+'(uint64_t x), T-LX System V AMD64. '+e['raw_request']+' Fixed signature, COPY parameter/result, no calls, exceptions, cleanup, variadic args, globals, dependencies, imports, init/fini or hidden effects. Use supplied exact native conversion profile '+fixture_conversion['id']+'.')
 rb=raw.encode();rawref={'availability':'PRESENT','artifact_id':'fixture.source.'+case,'media_type':'text/plain; charset=utf-8','size_bytes':str(len(rb)),'sha256':sha(rb),'location':'fixture/source/'+case}
 for format_row in fmt_registry:
  fp={'id':format_row['id'],'version':format_row['version'],'sha256':sha((D/format_row['schema']['path']).read_bytes())}
  sp={'id':'AIC.semantic.r8','version':'AIC.semantic.r8.1','sha256':sha(sem_asset.read_bytes())}
  context={'original_source_ref':rawref,'operation':'GENERATE','target':'T-LX','format':fp,'semantic':sp,'conversion_ref':conversion_ref,'conversion':fixture_conversion,'base':'NOT_CREATED','edit':'NOT_APPLICABLE','granted_runtime_effects':[],'action_scope':'INTAKE and symbol generation fixture','oracle_disclosure':'method/domain only; independent answers withheld'}
  u_i='Original request bytes:\n'+raw+'\nContext:\n'+jt(context)+'\n'+fullcat+'\n'+intake_wire+'\nINTAKE source/confirmation meanings:\n'+intake_meaning
  # Explicit trusted fixture facts; no synthetic actual confirmation or authority claimed.
  plan={'primary_goal':'exact original request above','clauses':[{'clause_id':'C_NATIVE','required':True,'meaning':'native T-LX unsigned u64 fixed ABI and export '+name},{'clause_id':'C_PURE','required':True,'meaning':'no external effects, calls, exceptions, cleanup or variadic args'},{'clause_id':'C_RESULT','required':True,'meaning':e['raw_request']}],'scope_ops':e['allowed_ops']+['module.export'],'scope_types':e['type_kinds'],'preservation':'no original base','profiles_and_conversion':'exact context above','semantic_version':'AIC.semantic.r8.1','abi_id':'DP09-ABI-T-LX'}
  u_g='Original request bytes:\n'+raw+'\nContext:\n'+jt(context)+'\nConfirmed scope design fixture (assumed source facts for size only):\n'+jt(plan)+'\n'+fullcat+'\n'+generate_wire+'\n'+core_legend+'\n'+MEANINGS[case]
  i=generation(sys_i,u_i);gbody=generation(sys_g,u_g)
  i_bytes=jt(i).encode();g_bytes=jt(gbody).encode()
  # Count local input content plus local serialized body as separate proxy; provider token count unknown.
  def counts(body):
   text='\n'.join(x['content'] for x in body['input'])
   return len(enc.encode(text)),len(enc.encode(jt(body)))
  ia,ib=counts(i);ga,gb=counts(gbody)
  key=case+'__'+format_row['wire_format']
  specimens[key]={'scope_fragment_evidence':FRAGMENT_PROOFS[case],'intake_fragment_evidence':intake_fragments,'source_bytes_text':raw,'fixture_context':context,'fixture_plan':plan,'intake':i,'generate':gbody,'intake_sha256':sha(i_bytes),'generate_sha256':sha(g_bytes),'local_o200k':{'input_content_tokens':[ia,ga,ia+ga],'serialized_body_tokens':[ib,gb,ib+gb]}}
  results.append((key,ia,ga,ia+ga,ib,gb,ib+gb))
print('complete local proxy samples',results)
OUT=pathlib.Path(__file__).parent
payload={'state':'DESIGN_ONLY_LOCAL_TOKEN_PROXY_NOT_PROVIDER_NOT_QC','basis':'prior conservative scope examples plus explicit native source assumptions; no claim of complete all-condition branch proof','provider_count':'NOT_RUN','quality':'NOT_RUN','implementation':'NOT_RUN','source_refs':{f:sha((D/f).read_bytes()) for f in ['OpcodeSchema.normalized.jsonl','DP04_OpcodeSlots.jsonl','DP04_CardProjection.design.jsonl','DP04_CodecDefinitionTable.jsonl','DP05_FinalOpcodeValidationRows.jsonl','DP05_FinalSemanticCoreContract.jsonl','DP02_FinalSemanticContract.jsonl','DP03_FinalModelContracts.schema.json','C16_OpcodeTargetRoutes.candidate.jsonl','DP09_FinalWireABIBindings.jsonl','DP09_FinalABITypeMatrix.jsonl','DP03_FinalScopedRenderExamples.json','DP03_FinalScopedAtomRegistry.jsonl','DP06_FinalNumericOpcodeBindings.jsonl']},'native_conversion_fixture_sha256':sha(fixture_bytes),'specimens':specimens,'counts':results,'limits':'Content token proxy from o200k_base. Actual provider input token count and model settings/availability must be measured in authorized later stage. Confirmed scope and native profile are artificial probe facts; selected scopes are not proof that unbound raw requests justify exclusions. Both paired formats use same selected semantic rows.'}
import sys
if len(sys.argv)!=2:raise SystemExit('Design-only proxy requires an explicit new output file')
pout=pathlib.Path(sys.argv[1]).resolve()
if pout.exists():raise SystemExit('Choose a fresh output path; preserve existing evidence')
pout.write_bytes((json.dumps(payload,ensure_ascii=False,indent=2)+'\n').encode())
print('specimen',pout,sha(pout.read_bytes()))
