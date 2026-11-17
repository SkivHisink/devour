"""Read-only registry and negative controls; never launch a product/helper."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

def main():
    parser=argparse.ArgumentParser(); parser.add_argument('--build',required=True,type=Path); args=parser.parse_args()
    root=Path(__file__).resolve().parents[2]
    spec=importlib.util.spec_from_file_location('registry_verifier',root/'scripts/cli-a/verify-test-registry.py')
    verifier=importlib.util.module_from_spec(spec); spec.loader.exec_module(verifier)
    manifest=json.loads((root/'tests/cli-a/phase-a3.json').read_text())
    registry=json.loads(subprocess.run(['ctest','--test-dir',str(args.build),'--show-only=json-v1'],capture_output=True,text=True,check=True).stdout)
    verify=lambda m,r:verifier.verify(m,r,root,args.build,Path(sys.executable))
    selected=verify(manifest,registry)
    for mutation in ('missing','command','disabled','label','duplicate','renamed-manifest'):
        changed=copy.deepcopy(registry); m=copy.deepcopy(manifest)
        target=next(t for t in changed['tests'] if t['name']==selected[0])
        if mutation=='missing': changed['tests'].remove(target)
        elif mutation=='command': target['command'].append('--unreviewed-fixture')
        elif mutation=='disabled': target['properties'].append({'name':'DISABLED','value':True})
        elif mutation=='label': next(p for p in target['properties'] if p['name']=='LABELS')['value']=['other']
        elif mutation=='duplicate': changed['tests'].append(copy.deepcopy(target))
        else: m['tests'][0]['name']='cli-a3.renamed'
        try: verify(m,changed)
        except ValueError: print('EXPECTED RED registry mutation:',mutation)
        else: raise AssertionError('registry mutation escaped: '+mutation)
    print('PASS exact six A3 registry bindings and six negative controls')
    return 0

if __name__=='__main__': sys.exit(main())
