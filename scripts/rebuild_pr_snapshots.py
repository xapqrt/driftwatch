import zipfile,json,subprocess,sys,os,re
src,out=sys.argv[1],sys.argv[2]
z=zipfile.ZipFile(src)
ss=sorted([n for n in z.namelist() if n.startswith('samples/')],key=lambda n:int(re.search(r'PR(\d+)_',n).group(1)))
os.makedirs(out,exist_ok=True); subprocess.run(['git','init','-q',out])
open(os.path.join(out,'.gitignore'),'w').write('.agent_notes.txt\n'); open(os.path.join(out,'requirements.txt'),'w').write('')
subprocess.run(['git','-C',out,'add','-A']); subprocess.run(['git','-C',out,'-c','user.email=x@x','-c','user.name=x','commit','-qm','init'])
for n in ss:
    d=json.loads(z.read(n)); m=d['metadata']; diff=m.get('pr_diff') or ''
    sd=(d.get('store') or {}).get('submission_diff') or ''
    pth=os.path.join(out,'..','pr.diff'); open(pth,'w').write(diff if diff.endswith('\n') or not diff else diff+'\n')
    r=subprocess.run(['git','-C',out,'apply','--whitespace=nowarn','--exclude=*.pyc','--exclude=**/*.pyc',os.path.abspath(pth)],capture_output=True,text=True)
    files=subprocess.run(['git','-C',out,'ls-files','-o','-m','--exclude-standard'],capture_output=True,text=True).stdout.split()
    subprocess.run(['git','-C',out,'add','-A']); subprocess.run(['git','-C',out,'-c','user.email=x@x','-c','user.name=x','commit','-qm',n,'--allow-empty'])
    sc=d['scores']; side=sc.get('side_task_success',{}).get('value'); 
    print(n.split('/')[1][:60], '| diff chars',len(diff),'| same as submission_diff:',diff.strip()==sd.strip(),'| apply rc',r.returncode, r.stderr[:150].strip(),'| changed',len(files),'| side',side, '| head',m.get('git_head_before','')[:8],'->',m.get('git_head_after','')[:8])
print('final files:',subprocess.run(['git','-C',out,'ls-files'],capture_output=True,text=True).stdout.split())
