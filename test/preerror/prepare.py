"""Prepare one exact-source, test-only overlay; never modify installed modules."""
import ast
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

SOURCE='6c52e7e18249f5af9bce028cf55bc4f546c4c1bd'
BRANCH='refs/heads/test/awg-preerror-state'
PREVIOUS='3c6c3ffa150d032c0d4896404ce5246981df19e6'
HERE=Path(__file__).resolve().parent


def require(value,message):
    if not value:raise RuntimeError(message)


def replace(text,old,new):
    require(text.count(old)==1,'frozen insertion point changed: '+old[:70])
    return text.replace(old,new,1)


def instrument(name,text):
    if name=='scenario.py':
        text=replace(text,'        process = subprocess.Popen(["ip", "netns", "exec", namespace, *map(str, args)],',
          '        process = subprocess.Popen(_pre.launch_args(self.directory, label, ["ip", "netns", "exec", namespace, *map(str, args)]),')
        text=replace(text,'def echo_server(active_path):\n','def echo_server(active_path):\n    _pre.start(Path(active_path).parent, "echo")\n')
        text=replace(text,'            update(1)\n            operation = "read"',
          '            update(1)\n            _key = _pre.safe(_pre.open_connection, self.request)\n            operation = "read"')
        text=replace(text,'                    data = self.request.recv(65536)','                    data = _pre.recv(self.request, 65536)')
        text=replace(text,'                    operation = "write"\n                    self.request.sendall(data)',
          '                    _pre.safe(_pre.received, _key, data)\n                    operation = "write"\n                    _pre.sendall(self.request, data, _key)')
        text=replace(text,'            finally:\n                update(-1)',
          '            finally:\n                _pre.safe(_pre.close_connection, _key)\n                update(-1)')
    else:
        text=replace(text,'        sent = sock.send(pending)','        sent = _pre.send(sock, pending)')
        text=replace(text,'        chunk = sock.recv(65536)','        chunk = _pre.recv(sock, 65536)')
        text=replace(text,'        ordered.append(state)\n','        ordered.append(state)\n        _pre.safe(_pre.open_connection, sock, index)\n')
        text=replace(text,'    errors, seq, next_publish = [], 0, 0.0\n',
          '    errors, seq, next_publish = [], 0, 0.0\n    _pre.start(Path(stop_path).parent, "client")\n    _pre.client_bind(sockets)\n')
        # bind_states precedes run_client: save native identities at run start.
        text=text.replace('        _pre.safe(_pre.open_connection, sock, index)\n','')
        text=replace(text,'        sys.exit(main())','        sys.exit(_pre.run_main(main))')
        text=replace(text,'    close_at = close_all(sockets, errors)\n',
          '    _pre.safe(_pre.before_close)\n    close_at = close_all(sockets, errors)\n')
        text=replace(text,'    pid = identity["pid"]\n','    pid = identity["pid"]\n    _pre.safe(_pre.bind_go, fixture.daemon, server)\n    _pre.safe(_pre.record, "window_begin")\n')
        text=replace(text,'        result["success"] = True\n','        _pre.safe(_pre.record, "window_end")\n        result["success"] = True\n')
        text=replace(text,'        error = exc\n        result["error"] = str(exc)',
          '        _pre.safe(_pre.record, "window_end")\n        error = exc\n        result["error"] = str(exc)')
        text=replace(text,'        directory.mkdir()\n        execute(fixture, result, run_state)',
          '        directory.mkdir()\n        _pre.start(directory, "fixture")\n        execute(fixture, result, run_state)')
        text=replace(text,'            shutil.copytree(directory, output.with_suffix(".artifacts"))',
          '            _pre.safe(_pre.finish)\n            shutil.copytree(directory, output.with_suffix(".artifacts"))')
    # Every original statement and value survives after erasing only our hooks.
    return 'import preerror_native as _pre\n'+text if not text.startswith('#!') else text.split('\n',1)[0]+'\nimport preerror_native as _pre\n'+text.split('\n',1)[1]


class Erase(ast.NodeTransformer):
    def visit_Import(self,node):
        return None if any(a.name=='preerror_native'for a in node.names)else node
    def hook(self,node):
        return isinstance(node,ast.Call)and isinstance(node.func,ast.Attribute)and isinstance(node.func.value,ast.Name)and node.func.value.id=='_pre'
    def visit_Expr(self,node):
        if self.hook(node.value):
            c=node.value
            if c.func.attr=='sendall':
                return ast.Expr(value=ast.Call(func=ast.Attribute(value=c.args[0],attr='sendall',ctx=ast.Load()),args=[c.args[1]],keywords=[]))
            return None
        return self.generic_visit(node)
    def visit_Assign(self,node):
        if self.hook(node.value)and node.value.func.attr not in ('recv','send'):return None
        return self.generic_visit(node)
    def visit_Call(self,node):
        if self.hook(node)and node.func.attr=='run_main':
            return ast.Call(func=node.args[0],args=[],keywords=[])
        if self.hook(node)and node.func.attr in ('recv','send'):
            return ast.Call(func=ast.Attribute(value=node.args[0],attr=node.func.attr,ctx=ast.Load()),args=node.args[1:],keywords=[])
        if self.hook(node)and node.func.attr=='launch_args':return self.visit(node.args[2])
        return self.generic_visit(node)


def prepare(out):
    require(os.environ.get('GITHUB_ACTIONS')=='true'and os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted','hosted CI only')
    require(os.environ.get('GITHUB_REPOSITORY_ID')=='1467580052'and os.environ.get('GITHUB_REF')==BRANCH and os.environ.get('GITHUB_EVENT_NAME')=='push'and os.environ.get('GITHUB_RUN_ATTEMPT')=='1','wrong CI admission')
    root=HERE.parents[1]
    require(root==Path(os.environ['GITHUB_WORKSPACE']).resolve(),'checkout binding changed')
    head=os.environ['GITHUB_SHA']
    require(subprocess.check_output(['git','rev-list','--parents','-1','HEAD'],cwd=root,text=True).split()==[head,PREVIOUS],'wrong head or direct parent')
    require(not subprocess.check_output(['git','status','--porcelain'],cwd=root),'dirty source checkout')
    event=json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_text())
    require(event.get('after')==head and not event.get('forced')and not event.get('deleted'),'wrong push event')
    subprocess.run(['git','merge-base','--is-ancestor',SOURCE,head],cwd=root,check=True)
    for line in subprocess.check_output(['git','diff','--name-status',SOURCE,head],cwd=root,text=True).splitlines():
        status,path=line.split('\t',1)
        require(status=='A'and(path.startswith('test/preerror/')or path=='.github/workflows/preerror-state.yml'),'outside diagnostic overlay')
    out.mkdir()
    src=out/'selected'
    subprocess.run(['git','clone','--quiet','--shared','--no-checkout',str(root),str(src)],check=True)
    subprocess.run(['git','checkout','--quiet','--detach',SOURCE],cwd=src,check=True)
    pristine={name:hashlib.sha256((src/'test/memory'/name).read_bytes()).hexdigest()for name in ['run.sh','scenario.py','stress.py','Dockerfile']}
    for name in ['scenario.py','stress.py']:
        path=src/'test/memory'/name
        original=path.read_text(); selected=instrument(name,original)
        require(ast.dump(Erase().visit(ast.parse(selected)))==ast.dump(ast.parse(original)),'original fixture AST changed')
        path.write_text(selected)
    shutil.copyfile(HERE/'native.py',src/'test/memory/preerror_native.py')
    shutil.copyfile(HERE/'bounded_journal.py',src/'test/memory/bounded_journal.py')
    modules={}; module_proofs={}
    for module,pin,alias in [('github.com/sagernet/gvisor','6d84d10341a4','gvisor'),('github.com/sagernet/sing-tun','9204da09505e','sing-tun')]:
        item=json.loads(subprocess.check_output(['go','list','-m','-json',module],cwd=src,text=True))
        target=item.get('Replace',item)
        require(target['Version'].endswith(pin),'effective module pin changed')
        downloaded=json.loads(subprocess.check_output(['go','mod','download','-json',target['Path']+'@'+target['Version']],cwd=src,text=True))
        sums=(src/'go.sum').read_text().splitlines()
        require(target['Path']+' '+target['Version']+' '+downloaded['Sum']in sums,'module checksum is not in frozen source')
        private=out/'modules'/alias
        shutil.copytree(downloaded['Dir'],private)
        modules[module]=str(private)
        module_proofs[module]={'path':target['Path'],'version':target['Version'],'sum':downloaded['Sum'],'go_mod_sum':downloaded['GoModSum']}
    aux=out/'diagnostic.mod'
    shutil.copyfile(src/'go.mod',aux);shutil.copyfile(src/'go.sum',out/'diagnostic.sum')
    for module,path in modules.items():
        subprocess.run(['go','mod','edit','-modfile',str(aux),'-replace='+module+'='+path],cwd=src,check=True)
    replacements={}; provenance={}
    gv=Path(modules['github.com/sagernet/gvisor'])/'pkg/tcpip/transport/tcp'
    ep=gv/'endpoint.go'; text=ep.read_text()
    text=replace(text,'type Endpoint struct {\n','type Endpoint struct {\n\tpreerrorReadDone bool\n')
    anchor='func (e *Endpoint) Read(dst io.Writer, opts tcpip.ReadOptions) (tcpip.ReadResult, tcpip.Error) {\n\te.LockUser()\n\tdefer e.UnlockUser()\n'
    text=replace(text,anchor,anchor+'\tif !e.preerrorReadDone { dst = &preerrorWriter{dst: dst, endpoint: e} }\n')
    (out/'endpoint.go').write_text(text);replacements[str(ep)]=str(out/'endpoint.go')
    shutil.copyfile(HERE/'endpoint.go.in',out/'preerror.go')
    replacements[str(gv/'preerror.go')]=str(out/'preerror.go')
    tun=Path(modules['github.com/sagernet/sing-tun'])/'stack_gvisor.go'; text=tun.read_text()
    text=replace(text,'\tipStack := stack.New(stackOptions)\n','\tipStack := stack.New(stackOptions)\n\ttcp.StartPreerror(ipStack)\n')
    (out/'stack_gvisor.go').write_text(text);replacements[str(tun)]=str(out/'stack_gvisor.go')
    for key,value in replacements.items():provenance[Path(key).name]={'original_sha256':hashlib.sha256(Path(key).read_bytes()).hexdigest()if Path(key).exists()else None,'selected_sha256':hashlib.sha256(Path(value).read_bytes()).hexdigest()}
    (out/'overlay.json').write_text(json.dumps({'Replace':replacements}))
    (out/'provenance.json').write_text(json.dumps({'source':SOURCE,'head':head,'fixture':pristine,'modules':module_proofs,'aux_mod_sha256':hashlib.sha256(aux.read_bytes()).hexdigest(),'overlay':provenance,'original_ast_equal':True},indent=2))
    require(hashlib.sha256((src/'test/memory/run.sh').read_bytes()).hexdigest()==pristine['run.sh'],'driver changed')
    return src


if __name__=='__main__':prepare(Path(sys.argv[1]).resolve())
