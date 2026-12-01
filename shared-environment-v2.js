/* Shared Environment Profile v2 — local-only storage and explicit migration.
 * Canonical implementation. Vendor identical bytes in TID and VID.
 * No automatic migration, network access, or alias inference. */
(function(root,factory){
  'use strict';
  const api=factory();
  if(typeof module==='object'&&module.exports)module.exports=api;
  else root.PeridotanSharedEnvironment=api;
})(typeof globalThis!=='undefined'?globalThis:this,function(){
  'use strict';
  const KEY='peridotan-security-environment-v2';
  const BACKUP_KEY=KEY+'-migration-backup';
  const TID_KEY='peridotan-security-environment-v1';
  const VID_KEY='vulnerability-intelligence-watchlist-v0.9';
  const OLD_KEYS=['kev-dashboard-watchlist-v0.7','emerging-risk-watchlist-v0.8'];
  const SOURCE_KEYS=[TID_KEY,VID_KEY,...OLD_KEYS];
  class ProfileError extends Error{
    constructor(code,message){super(message);this.name='ProfileError';this.code=code}
  }
  const fail=(code,message)=>{throw new ProfileError(code,message)};
  const plain=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
  const clean=v=>typeof v==='string'?v.trim():fail('INVALID','Expected text');
  const norm=v=>clean(v).toLowerCase();
  const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
  const pairKey=p=>JSON.stringify([norm(p.vendor),norm(p.product)]);
  function list(raw,parse,key){
    if(!Array.isArray(raw))fail('INVALID',key+' must be an array');
    const seen=new Set(),out=[];
    for(const item of raw){
      const value=parse(item);
      const id=typeof value==='string'?norm(value):pairKey(value);
      if(!seen.has(id)){seen.add(id);out.push(value)}
    }
    return out;
  }
  function text(v){const s=clean(v);if(!s)fail('INVALID','Empty platform or technology');return s}
  function product(v){
    if(!plain(v))fail('INVALID','Invalid product row');
    const vendor=clean(v.vendor),p=clean(v.product===undefined?'':v.product);
    if(!vendor)fail('INVALID','Vendor required');
    return {vendor,product:p};
  }
  function fields(raw){
    if(!plain(raw))fail('INVALID','Invalid profile');
    return {platforms:list(raw.platforms,text,'platforms'),products:list(raw.products,product,'products'),technologies:list(raw.technologies,text,'technologies')};
  }
  const empty=()=>({platforms:[],products:[],technologies:[]});
  function parse(raw,key){
    try{return JSON.parse(raw)}catch{fail('CORRUPT','Invalid JSON: '+key)}
  }
  function v2(raw){
    if(!plain(raw)||raw.schema_version!=='2.0')fail('VERSION','Unsupported Environment Profile schema');
    if(!Number.isSafeInteger(raw.revision)||raw.revision<1||typeof raw.updated_at!=='string'||!Number.isFinite(Date.parse(raw.updated_at)))fail('INVALID','Invalid revision or timestamp');
    return {schema_version:'2.0',revision:raw.revision,updated_at:raw.updated_at,...fields(raw)};
  }
  function fromTid(raw){
    const o=parse(raw,TID_KEY);
    if(!plain(o)||o.schema_version!=='1.0')fail('VERSION','Unsupported TID legacy schema');
    return fields(o);
  }
  function fromVid(raw,key){return list(parse(raw,key),product,key)}
  function union(a,b){return list([...a,...b],product,'products')}
  const missing=(a,b)=>{const ids=new Set(b.map(pairKey));return a.filter(p=>!ids.has(pairKey(p)))};
  function overlaps(rows){
    return rows.filter(p=>p.product&&rows.some(q=>!q.product&&norm(q.vendor)===norm(p.vendor)));
  }
  // Match existing VID semantics: exact trim/case-insensitive, vendor-wide
  // only when the product field is empty. No fuzzy/alias conversion.
  function matchesProduct(products,vendor,productName){
    if(typeof vendor!=='string'||typeof productName!=='string')return false;
    const v=norm(vendor),p=norm(productName);
    return products.some(r=>norm(r.vendor)===v&&(!r.product||norm(r.product)===p));
  }
  function compareMatches(before,after,records){
    if(!Array.isArray(records))fail('INVALID','Records must be an array');
    const ids=rows=>new Set(records.filter(r=>Array.isArray(r.pairs)&&r.pairs.some(p=>matchesProduct(rows,p.vendor,p.product))).map(r=>text(r.id)));
    const a=ids(before),b=ids(after);
    return {added:[...b].filter(id=>!a.has(id)),removed:[...a].filter(id=>!b.has(id)),before:a.size,after:b.size};
  }
  function createStore(options={}){
    // Resolve localStorage lazily: browsers may throw even accessing it.
    const storage=()=>options.storage!==undefined?options.storage:globalThis.localStorage;
    const read=key=>{try{return storage().getItem(key)}catch{fail('STORAGE','Cannot read browser storage')}};
    const write=(key,value)=>{try{storage().setItem(key,value)}catch{fail('STORAGE','Cannot save browser storage')}};
    const now=options.now||(()=>new Date().toISOString());
    const locks=options.locks!==undefined?options.locks:(typeof navigator!=='undefined'?navigator.locks:null);
    const locked=fn=>locks&&typeof locks.request==='function'?locks.request(KEY,{mode:'exclusive'},fn):Promise.resolve().then(fn);
    function load(){
      const raw=read(KEY);
      return raw===null?null:v2(parse(raw,KEY));
    }
    function sourceSnapshot(){return Object.fromEntries(SOURCE_KEYS.map(key=>[key,read(key)]))}
    function preview(){
      if(load()!==null)fail('ACTIVE','Shared profile already exists; migration is not available');
      const snapshot=sourceSnapshot();
      const tid=snapshot[TID_KEY]===null?empty():fromTid(snapshot[TID_KEY]);
      let vid=[],vidSource=[];
      if(snapshot[VID_KEY]!==null){vid=fromVid(snapshot[VID_KEY],VID_KEY);vidSource=[VID_KEY]}
      else for(const key of OLD_KEYS)if(snapshot[key]!==null){vid=union(vid,fromVid(snapshot[key],key));vidSource.push(key)}
      const proposed=union(tid.products,vid);
      return {snapshot,tid,vid,tidPresent:snapshot[TID_KEY]!==null,vidPresent:vidSource.length>0,vidSource,proposed,
        tidOnly:missing(tid.products,vid),vidOnly:missing(vid,tid.products),vendorWideOverlap:overlaps(proposed),
        divergent:missing(tid.products,vid).length>0||missing(vid,tid.products).length>0};
    }
    function selectProducts(p,choice,custom){
      if(choice==='tid')return p.tid.products;
      if(choice==='vid')return p.vid;
      if(choice==='union')return p.proposed;
      if(choice==='custom')return list(custom,product,'custom products');
      fail('CONFIRM','Choose TID, VID, union or edited products explicitly');
    }
    function persist(next,expectedRaw){
      const candidate=v2(next);
      if(read(KEY)!==expectedRaw)fail('STALE','Profile changed; reload before saving');
      const encoded=JSON.stringify(candidate);
      write(KEY,encoded);
      if(read(KEY)!==encoded)fail('STALE','Profile changed during save; reload');
      return v2(parse(encoded,KEY));
    }
    async function migrate(snapshot,choice,custom){
      return locked(()=>{
        const p=preview();
        if(!same(snapshot,p.snapshot))fail('STALE','Legacy data changed; preview again');
        const products=selectProducts(p,choice,custom);
        // The original legacy keys are never changed. Keep the exact raw
        // input in a separate local backup before activating v2.
        const backup=JSON.stringify({schema_version:'1.0',sources:p.snapshot});
        const existing=read(BACKUP_KEY);
        if(existing!==null&&existing!==backup)fail('BACKUP','Different migration backup exists; export/repair before retry');
        if(existing===null)write(BACKUP_KEY,backup);
        if(read(BACKUP_KEY)!==backup)fail('BACKUP','Backup verification failed');
        if(!same(sourceSnapshot(),p.snapshot))fail('STALE','Legacy data changed during migration; preview again');
        return persist({schema_version:'2.0',revision:1,updated_at:now(),platforms:p.tid.platforms,technologies:p.tid.technologies,products},null);
      });
    }
    async function save(next,expectedRevision){
      return locked(()=>{
        const raw=read(KEY);
        if(raw===null)fail('INACTIVE','Shared profile not activated');
        const current=v2(parse(raw,KEY));
        if(!Number.isSafeInteger(expectedRevision)||expectedRevision!==current.revision)fail('STALE','Profile changed; reload before saving');
        return persist({schema_version:'2.0',revision:current.revision+1,updated_at:now(),...fields(next)},raw);
      });
    }
    async function clear(scope,expectedRevision,confirmed){
      if(confirmed!==true)fail('CONFIRM','Clear requires explicit confirmation');
      const current=load();
      if(current===null)fail('INACTIVE','Shared profile not activated');
      if(scope!=='all'&&scope!=='products')fail('INVALID','Unknown clear scope');
      return save(scope==='all'?empty():{...current,products:[]},expectedRevision);
    }
    function exportRaw(){return Object.fromEntries([KEY,BACKUP_KEY,...SOURCE_KEYS].map(key=>[key,read(key)]))}
    function subscribe(callback,win=globalThis){
      let active=true;
      const notify=()=>{if(active)callback()};
      const onStorage=e=>{if(e.key===KEY||e.key===null||SOURCE_KEYS.includes(e.key))notify()};
      const onVisible=()=>{if(win.document?.visibilityState==='visible')notify()};
      win.addEventListener('storage',onStorage);
      win.document?.addEventListener('visibilitychange',onVisible);
      return ()=>{active=false;win.removeEventListener('storage',onStorage);win.document?.removeEventListener('visibilitychange',onVisible)};
    }
    return {load,preview,migrate,save,clear,exportRaw,subscribe,hasWebLocks:!!(locks&&typeof locks.request==='function')};
  }
  return {KEY,BACKUP_KEY,TID_KEY,VID_KEY,OLD_KEYS,ProfileError,createStore,matchesProduct,compareMatches};
});
