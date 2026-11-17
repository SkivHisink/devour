"""Offline reference oracle; server tree read-only, public output synthetic only."""
import argparse, hashlib, ipaddress, json, pathlib, stringprep, sys, unicodedata
sys.dont_write_bytecode = True
def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists(): raise RuntimeError('exclusive output exists')
    path.write_bytes(json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':')).encode('ascii'))
def main():
    p=argparse.ArgumentParser();p.add_argument('--server-root',required=True);p.add_argument('--output',required=True);p.add_argument('--private-output',required=True);p.add_argument('--candidate',required=True);a=p.parse_args()
    server=pathlib.Path(a.server_root);sys.path.insert(0,str(server))
    source_files=sorted(set([server/'client_api'/n for n in ('rulesets.py','ruleset_delivery.py','ruleset_source.py','manifest_crypto.py','authorities.py')]+list((server/'client_api').glob('ruleset_daily*.py'))+list((server/'client_api/contracts').glob('ruleset*.schema.json'))+list((server/'rulesets').glob('*TRACK-C.md'))+[server/'rulesets/PHASE2A-HAPP.md']))
    before={str(f.relative_to(server)):hashlib.sha256(f.read_bytes()).hexdigest() for f in source_files}
    from client_api import rulesets as rs, ruleset_daily as daily
    from client_api.manifest_crypto import canonical_unsigned_manifest
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    class Signer:
        def __init__(self,role,seed):
            self.key_id='fixture-'+role;self.private=Ed25519PrivateKey.from_private_bytes(bytes([seed])*32);self.public=self.private.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        def sign(self,raw):return self.private.sign(raw)
    master,learned,online,release=[Signer(r,i) for i,r in enumerate(('master','learned','online','release'),1)]
    from client_api.authorities import AuthorityRegistry, MASTER, LEARNED, ONLINE, RELEASE
    authorities=AuthorityRegistry({MASTER:{master.key_id:master.public},LEARNED:{learned.key_id:learned.public},ONLINE:{online.key_id:online.public},RELEASE:{release.key_id:release.public},'s6a':{online.key_id:online.public}})
    now=1791586800
    records=[{'category':'never_direct','match_type':'domain_suffix','value':'guard.test'}, {'category':'never_direct','match_type':'domain_exact','value':'xn--e1afmkfd.test'}, {'category':'never_direct','match_type':'cidr','value':'2001:db8:1::/48'}, {'category':'blocked_via_vpn','match_type':'domain_exact','value':'blocked.test'}, {'category':'blocked_via_vpn','match_type':'cidr','value':'192.0.2.0/24'}, {'category':'via_vpn_ports','proto':'tcp','port':9339}]
    static=rs.normalize_content(records,synthetic=True)
    payload,mblobs=daily.static_payload(static,{learned.key_id:learned.public},source_checked_at=rs.timestamp(now-10))
    md=daily.sign(payload,master,version=7,now=now-5,expires_at=rs.timestamp(now+2591990))
    verified=daily.verify_release(rs.canonical_bytes(md),mblobs,{master.key_id:master.public},now=now,allow_synthetic=True,authorities=authorities)
    extracted={'rows':[{'record':{'category':'blocked_via_vpn','match_type':'learned_ip','value':'198.51.100.0/25'}}], 'exported_at':rs.timestamp(now-5),'latest_exported_at':rs.timestamp(now-3),'expires_at':rs.timestamp(now-5+86400)}
    payload,lblobs=daily.learned_payload(extracted,verified)
    ld=daily.sign(payload,learned,version=9,now=now-1,expires_at=extracted['expires_at'])
    content,newfloors=daily.accept_pair(rs.canonical_bytes(md),mblobs,rs.canonical_bytes(ld),lblobs,{master.key_id:master.public},{learned.key_id:learned.public},{online.key_id:online.public},now=now,floors={},allow_synthetic=True,authorities=authorities)
    meta=daily.sign({'kind':daily.METADATA_KIND,'name':'ru-direct','master':daily.artifact(rs.canonical_bytes(md)), 'learned':daily.artifact(rs.canonical_bytes(ld)), 'composite_sha256':rs.sha256(rs.canonical_bytes(content)), 'required_capabilities':[daily.CAPABILITY,rs.LEARNED_CAPABILITY,rs.PORT_CAPABILITY], 'last_known_good_max_s':86400, 'master_version':7,'learned_version':9},online,version=11,now=now,expires_at=rs.timestamp(now+300))
    # Complete legacy metadata and port shard, with exact own-data attribution.
    blobs={};artifacts=[];categories={}
    for cat,rows in rs.content_categories(static).items():
        if not rows:categories[cat]={'records':0,'artifacts':[]};continue
        fmt=rs.PORT_SHARD_FORMAT if cat==rs.PORT_CATEGORY else rs.SHARD_FORMAT
        raw=rs.canonical_bytes({'schema':1,'semantics_version':1,'synthetic':True,'records':[{'category':cat,**r} for r in rows]});digest=rs.sha256(raw);blobs[digest]=raw
        artifacts.append({'sha256':digest,'size':len(raw),'format':fmt,'required':True,'path':'/ruleset-assets/'+digest});categories[cat]={'records':len(rows),'artifacts':[digest]}
    note=rs.canonical_bytes({'schema':1,'synthetic':True,'ownership':'own-entry-routing','notice':'Own entry routing definitions; no third-party geodata.'});notehash=rs.sha256(note);blobs[notehash]=note
    artifacts.append({'sha256':notehash,'size':len(note),'format':rs.OWN_DATA_FORMAT,'required':True,'path':'/ruleset-assets/'+notehash})
    digest=rs.sha256(rs.canonical_bytes(static))
    legacy=rs.sign_ruleset_document({'kind':rs.KINDS['ru-direct'],'name':'ru-direct','preset':'ru-direct','default_action':'direct','precedence':list(rs.CATEGORIES),'last_known_good_max_s':86400,'semantics_version':1,'synthetic':True,'ruleset_generation':digest,'ruleset_sha256':digest,'categories':{k:categories[k] for k in rs.CATEGORIES},'via_vpn_ports':categories[rs.PORT_CATEGORY],'required_capabilities':[rs.PORT_CAPABILITY],'artifacts':sorted(artifacts,key=lambda r:r['sha256']),'own_data_artifact':notehash,'content_created_at':rs.timestamp(now-10),'source_checked_at':rs.timestamp(now-5),'minimum_consumer_contract':rs.PORT_CONTRACT},online,version=4,source_revision=4,source_publication_version=4,issued_at=now,ttl_s=300)
    assert rs.verify_ruleset_bundle(legacy,blobs,{online.key_id:online.public},now=now,allow_synthetic=True,supported_capabilities=[rs.PORT_CAPABILITY])==static
    import base64
    def control(stopped,version):
        doc={'kind':'devour-ruleset-stop','schema':1,'audience':'devour','version':version,'source_revision':0,'source_publication_version':0,'issued_at':rs.timestamp(now),'expires_at':rs.timestamp(now+300),'names':sorted(rs.PRESETS),'stopped':stopped,'reason':'operator_stop' if stopped else 'running'}
        doc['signature']={'alg':'ed25519','canonicalization':'devour-json-v1','key_id':online.key_id,'value':base64.b64encode(online.sign(canonical_unsigned_manifest(doc))).decode('ascii')};return doc
    def corpus(c,when):
        evaluator=rs.ReferenceEvaluator(c,allow_synthetic=c['synthetic'],supported_capabilities=[rs.PORT_CAPABILITY,rs.LEARNED_CAPABILITY],now=when);inputs=[]
        for domain in ('allowed.test','guard.test','a.guard.test','evilguard.test','blocked.test','EXAMPLE.TEST...','xn--e1afmkfd.test','xn--fa-hia.test','xn--invalid-.test','\u0440\u0444.test'):
            for proto,port in (('tcp',9339),('udp',9339),('tcp',9340)):
                inputs.append({'domain':domain,'destination_ip':'203.0.113.1','proto':proto,'destination_port':port,'now':when})
        all_records=rs.content_records(c)
        static_records=[r for r in all_records if r.get('match_type')!='learned_ip']
        learned_records=[r for r in all_records if r.get('match_type')=='learned_ip']
        # Full real content is validated; sample learned boundaries to keep the
        # deliberately linear independent Python oracle bounded on this PC.
        sampled=learned_records[::max(1,len(learned_records)//128)]
        for r in static_records+sampled:
            if r['category']==rs.PORT_CATEGORY:continue
            if r['match_type'] in ('cidr','learned_ip'):
                net=ipaddress.ip_network(r['value']);ips=[net.network_address,net.broadcast_address]
                if int(net.network_address)>0:ips.append(ipaddress.ip_address(int(net.network_address)-1))
                if int(net.broadcast_address)<2**net.max_prefixlen-1:ips.append(ipaddress.ip_address(int(net.broadcast_address)+1))
                for ip in ips:inputs.append({'domain':'allowed.test','destination_ip':str(ip),'proto':'tcp','destination_port':9340,'now':when})
            else:
                for name in (r['value'],'a.'+r['value'],'evil'+r['value']):inputs.append({'domain':name,'destination_ip':'203.0.113.1','proto':'tcp','destination_port':9340,'now':when})
        inputs += [{'proto':'tcp','destination_port':9340,'destination_ip':'::ffff:192.0.2.1','now':when},{'proto':'tcp','destination_port':9340,'dns_failed':True,'now':when},{'domain':'allowed.test','now':when},{'proto':'tcp','destination_port':9340,'destination_ip':'invalid','now':when}]
        if 'learned_ip' in c:
            expiry=rs._seconds(c['learned_ip']['expires_at'])
            inputs += [{'domain':'allowed.test','destination_ip':'203.0.113.1','proto':'tcp','destination_port':9340,'now':t} for t in (expiry-1,expiry,expiry+1,rs._seconds(c['learned_ip']['exported_at'])-1)]
        return [{'input':i,'expected':evaluator.decide(**i)} for i in inputs]
    output=pathlib.Path(a.output)
    golden={'now':now,'keys':{s.key_id.split('-')[-1]:{s.key_id:s.public.hex()} for s in (master,learned,online,release)},'daily':{'metadata':meta,'master':md,'learned':ld,'master_blobs':{k:v.decode('ascii') for k,v in mblobs.items()},'learned_blobs':{k:v.decode('ascii') for k,v in lblobs.items()}},'legacy':{'document':legacy,'blobs':{k:v.decode('ascii') for k,v in blobs.items()},'content':static},'stop':control(True,13),'resume':control(False,14),'content':content,'vectors':corpus(content,now),'reference_floors':newfloors}
    write(output/'golden.json',golden)
    # Public Unicode3.2 normalization tables, independent of fleet content.
    u=unicodedata.ucd_3_2_0
    def ranges(values):
        result=[]
        for cp in values:
            if result and result[-1][1]+1==cp:result[-1][1]=cp
            else:result.append([cp,cp])
        return result
    rejects=[];randal=[];l=[];combining=[];pairs=[]
    for cp in range(0x110000):
        ch=chr(cp)
        if (any(f(ch) for f in (stringprep.in_table_a1,stringprep.in_table_b1,stringprep.in_table_c12,stringprep.in_table_c22,stringprep.in_table_c3,stringprep.in_table_c4,stringprep.in_table_c5,stringprep.in_table_c6,stringprep.in_table_c7,stringprep.in_table_c8,stringprep.in_table_c9)) or u.normalize('NFKC',stringprep.map_table_b2(ch))!=ch):rejects.append(cp)
        if stringprep.in_table_d1(ch):randal.append(cp)
        if stringprep.in_table_d2(ch):l.append(cp)
        cc=u.combining(ch)
        if cc:combining.append([cp,cc])
        dec=u.decomposition(ch)
        if dec and not dec.startswith('<'):
            d=[int(v,16) for v in dec.split()]
            if len(d)==2 and u.normalize('NFC',''.join(chr(v) for v in d))==ch:pairs.append(d)
    write(output/'idna2003-tables.json',{'reject_ranges':ranges(rejects),'randal_ranges':ranges(randal),'l_ranges':ranges(l),'combining':combining,'composition_pairs':sorted(pairs)})
    private=pathlib.Path(a.private_output);realraw=(pathlib.Path(a.candidate)/'build/complete-content-private.json').read_bytes();real=rs.load_ruleset_json(realraw,maximum_bytes=rs.MAX_CANONICAL_BYTES);rs.validate_content(real)
    when=rs._seconds(real['learned_ip']['exported_at'])+1 if 'learned_ip' in real else now
    real_vectors=corpus(real,when)
    write(private/'real-r4-oracle.json',{'content':real,'vectors':real_vectors})
    after={str(f.relative_to(server)):hashlib.sha256(f.read_bytes()).hexdigest() for f in source_files}
    if after!=before:raise RuntimeError('server changed during oracle generation')
    write(private/'reference-receipt.json',{'source_hashes':before,'candidate_content_sha256':hashlib.sha256(realraw).hexdigest(),'synthetic_vectors':len(golden['vectors']),'real_vectors':len(real_vectors),'server_read_only':True,'fleet_data_in_public_fixtures':False})
    print('synthetic vectors',len(golden['vectors']),'real vectors',len(real_vectors),'reference PASS')
if __name__=='__main__':main()
